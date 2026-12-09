//go:build windows

package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Microsoft/hcsshim/internal/sibling"
	"github.com/urfave/cli"
)

func TestSiblingShellRejectsNonTerminalRequests(t *testing.T) {
	for _, request := range []struct {
		name    string
		frame   byte
		payload []byte
	}{
		{name: "retired bundled hello", frame: 2},
		{name: "retired image hello", frame: 3},
		{name: "retired hello with payload", frame: 2, payload: []byte("unexpected")},
		{name: "input before resize", frame: frameInput, payload: []byte("sh")},
		{name: "malformed resize", frame: frameResize, payload: []byte{80, 0}},
	} {
		for _, protected := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/protected=%v", request.name, protected), func(t *testing.T) {
				server, client := net.Pipe()
				defer client.Close()
				if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
					t.Fatal(err)
				}

				done := make(chan struct{})
				go func() {
					defer close(done)
					siblingShellSession(context.Background(), nil, "workload", server, protected)
				}()
				if err := sibling.WriteTerminalFrame(client, request.frame, request.payload); err != nil {
					t.Fatal(err)
				}
				response, err := io.ReadAll(client)
				if err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(string(response), "expected an initial terminal resize frame") ||
					!strings.Contains(string(response), "run.ps1 container") {
					t.Fatalf("missing protocol rejection: %q", response)
				}
				<-done
			})
		}
	}
}

func TestSiblingControlsRequireSavedSession(t *testing.T) {
	path := filepath.Join(t.TempDir(), sibling.ControlSessionFilename)
	session, err := sibling.NewControlSession(path, sibling.ControlOwnerContainerd, map[string]string{"workload": "owned-vm"})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	for _, args := range [][]string{
		{"attach", "workload"},
		{"stop"},
		{"seal", "--mask", "0", "workload"},
		{"stop", "--session", path},
		{"attach", "--session", filepath.Join(t.TempDir(), "missing.json"), "workload"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			app := cli.NewApp()
			app.Commands = []cli.Command{siblingAttachCommand, siblingStopCommand, siblingSealCommand}
			app.Writer, app.ErrWriter = io.Discard, io.Discard
			err := app.Run(append([]string{"uvmboot"}, args...))
			if err == nil {
				t.Fatal("control request proceeded without a valid matching session endpoint")
			}
			if args[0] == "stop" && len(args) > 1 && !strings.Contains(err.Error(), "CRI") {
				t.Fatalf("containerd stop did not retain CRI ownership: %v", err)
			}
		})
	}
}
