//go:build windows

package sibling

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
)

func testControlSession(t *testing.T, path, owner string) *ControlSession {
	t.Helper()
	session, err := NewControlSession(path, owner, map[string]string{"workload": filepath.Base(filepath.Dir(path)) + "-vm"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := session.Close(); err != nil {
			t.Error(err)
		}
	})
	return session
}

func testControlShellServer(session *ControlSession, endpoints []ShellEndpoint, onStop func(error)) (*ShellServer, error) {
	return newShellServer(context.Background(), endpoints, onStop, func(name string) (net.Listener, error) {
		path, err := session.Pipe(name)
		if err != nil {
			return nil, err
		}
		// Isolated test pipes use the current user's ACL, not the elevated owner ACL.
		return winio.ListenPipe(path, nil)
	})
}

func TestControlSessionLeaseAndFreshIdentity(t *testing.T) {
	path := filepath.Join(t.TempDir(), ControlSessionFilename)
	first := testControlSession(t, path, ControlOwnerHCS)
	saved, err := LoadControlSession(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewControlSession(path, ControlOwnerHCS, map[string]string{"workload": "other-vm"}); err == nil {
		t.Fatal("a second owner replaced a live control session")
	}
	unchanged, err := LoadControlSession(path)
	if err != nil || unchanged.ID != saved.ID {
		t.Fatalf("failed acquisition changed saved identity: %+v, %v", unchanged, err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	second := testControlSession(t, path, ControlOwnerHCS)
	if second.state.ID == saved.ID || second.state.Endpoints["workload"] == saved.Endpoints["workload"] {
		t.Fatal("replacement launch inherited a stale endpoint")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if conn, err := winio.DialPipeContext(ctx, saved.Endpoints["stop"]); err == nil {
		_ = conn.Close()
		t.Fatal("stale session found a replacement owner")
	}
}

func TestControlSessionRejectsInvalidSavedState(t *testing.T) {
	for _, name := range []string{"foreign endpoint", "duplicate VM", "unknown owner", "unknown field", "trailing data", "oversized"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), ControlSessionFilename)
			session := testControlSession(t, path, ControlOwnerHCS)
			state, err := LoadControlSession(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := session.Close(); err != nil {
				t.Fatal(err)
			}
			switch name {
			case "foreign endpoint":
				state.Endpoints["workload"] = `\\.\pipe\unrelated-owner`
			case "duplicate VM":
				state.VMs["diode"] = state.VMs["workload"]
				state.Endpoints["diode"] = controlPipe(state.ID, "diode")
			case "unknown owner":
				state.Owner = "unknown"
			}
			data, err := json.Marshal(state)
			if err != nil {
				t.Fatal(err)
			}
			switch name {
			case "unknown field":
				data = append([]byte(`{"unexpected":true,`), data[1:]...)
			case "trailing data":
				data = append(data, []byte(` {}`)...)
			case "oversized":
				data = append(data, []byte(strings.Repeat(" ", 16384))...)
			}
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadControlSession(path); err == nil {
				t.Fatal("invalid saved state was accepted")
			}
		})
	}
}

func TestControlSessionsRouteAttachAndStopIndependently(t *testing.T) {
	var sessions []*ControlSession
	var servers []*ShellServer
	for range 2 {
		session := testControlSession(t, filepath.Join(t.TempDir(), ControlSessionFilename), ControlOwnerHCS)
		server, err := testControlShellServer(session, []ShellEndpoint{{
			Name: "workload",
			Serve: func(_ context.Context, conn net.Conn) {
				_, _ = io.WriteString(conn, session.state.VMs["workload"])
			},
		}}, func(error) {})
		if err != nil {
			t.Fatal(err)
		}
		closeTestShellServer(t, server)
		sessions = append(sessions, session)
		servers = append(servers, server)
	}
	readRole := func(session *ControlSession) {
		t.Helper()
		saved, err := LoadControlSession(session.Path())
		if err != nil {
			t.Fatal(err)
		}
		timeout := time.Second
		conn, err := winio.DialPipe(saved.Endpoints["workload"], &timeout)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(conn)
		if err != nil || string(data) != saved.VMs["workload"] {
			t.Fatalf("attach reached the wrong owner: %q, %v", data, err)
		}
	}
	readRole(sessions[0])
	readRole(sessions[1])
	timeout := time.Second
	conn, err := winio.DialPipe(sessions[0].state.Endpoints["stop"], &timeout)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	terminalTestReceive(t, servers[0].Stopped())
	select {
	case <-servers[1].Done():
		t.Fatal("stopping one session canceled the other")
	default:
	}
	readRole(sessions[1])
}

func TestControlSessionRetainsContainerdStopOwnership(t *testing.T) {
	session := testControlSession(t, filepath.Join(t.TempDir(), ControlSessionFilename), ControlOwnerContainerd)
	saved, err := LoadControlSession(session.Path())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := saved.Pipe("stop"); err == nil {
		t.Fatal("containerd session exposed a native stop endpoint")
	}
	if server, err := NewShellServer(context.Background(), session, nil, func(error) {}); err == nil {
		_ = server.Close()
		t.Fatal("containerd session acquired a native stop listener")
	}
}

func TestControlSessionSealRejectsMismatchedVM(t *testing.T) {
	session := testControlSession(t, filepath.Join(t.TempDir(), ControlSessionFilename), ControlOwnerHCS)
	server, err := testControlShellServer(session, []ShellEndpoint{{
		Name: "workload",
		Serve: func(_ context.Context, conn net.Conn) {
			kind, payload, err := ReadTerminalFrame(conn)
			if err == nil {
				_ = ServePartitionSeal(conn, "workload", kind, payload, func(uint64) (string, error) {
					return "different-vm", nil
				})
			}
		},
	}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	closeTestShellServer(t, server)
	saved, err := LoadControlSession(session.Path())
	if err != nil {
		t.Fatal(err)
	}
	result, err := RequestPartitionSeal(saved, "workload", 0)
	if err == nil || !strings.Contains(err.Error(), "saved session") || result == nil {
		t.Fatalf("mismatched seal reply not preserved/rejected: %+v, %v", result, err)
	}
	if _, err := RequestPartitionSeal(nil, "workload", 0); err == nil {
		t.Fatal("seal accepted missing saved identity")
	}
	if _, err := LoadControlSession("relative.json"); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("relative session path was not rejected: %v", err)
	}
}
