//go:build windows

package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/urfave/cli"
)

func TestDiagnosticCommand(t *testing.T) {
	for _, test := range []struct {
		args     []string
		wantCode int
		wantText string
	}{
		{[]string{"diagnostic", "boot", "--help"}, 0, "uvmboot diagnostic boot"},
		{[]string{"diagnostic", "boot"}, 2, "require -vmgs"},
		{[]string{"diagnostic", "boot", "--unknown"}, 2, "flag provided but not defined"},
		{[]string{"--cpus", "8", "diagnostic", "boot", "--help"}, 1, "not global --cpus"},
		{[]string{"diagnostic", "sealtest", "--help"}, 0, "uvmboot diagnostic sealtest"},
		{[]string{"diagnostic", "sealtest", "inventory", "--help"}, 0, "check-port-pool"},
		{[]string{"diagnostic", "sealtest"}, 2, "missing command"},
		{[]string{"diagnostic", "sealtest", "unknown"}, 2, "unknown command"},
		{[]string{"--cpus", "8", "diagnostic", "sealtest", "--help"}, 1, "not global --cpus"},
		{[]string{"diagnostic", "verify-report", "--help"}, 0, "embedded CPA signing key is not authenticated"},
		{[]string{"diagnostic", "verify-report", "file"}, 2, "expected binary AHVF signed prefix on stdin"},
		{[]string{"diagnostic", "verify-report", "--unknown"}, 2, "flag provided but not defined"},
		{[]string{"--cpus", "8", "diagnostic", "verify-report", "--help"}, 1, "not global --cpus"},
	} {
		t.Run(strings.Join(test.args, " "), func(t *testing.T) {
			var output bytes.Buffer
			app := cli.NewApp()
			app.Writer, app.ErrWriter = &output, &output
			app.ExitErrHandler = func(*cli.Context, error) {}
			app.Commands = []cli.Command{diagnosticCommand}
			app.Flags = []cli.Flag{cli.Uint64Flag{Name: "cpus"}}
			err := app.Run(append([]string{"runner"}, test.args...))
			code := 0
			if err != nil {
				code = 1
				var exit cli.ExitCoder
				if errors.As(err, &exit) {
					code = exit.ExitCode()
				}

				output.WriteString(err.Error())
			}
			if code != test.wantCode || !strings.Contains(output.String(), test.wantText) {
				t.Fatalf("code=%d error=%v output=%s", code, err, &output)
			}
		})
	}
}

func TestDiagnosticCommandDefaultWriters(t *testing.T) {
	for _, name := range []string{"boot", "sealtest", "verify-report"} {
		app := cli.NewApp()
		app.Commands = []cli.Command{diagnosticCommand}
		if err := app.Run([]string{"runner", "diagnostic", name, "--help"}); err != nil {
			t.Fatal(err)
		}

	}
}

func TestReportDiagnostic(t *testing.T) {
	var output bytes.Buffer
	if err := runReportDiagnostic(nil, strings.NewReader("invalid prefix"), &output); err == nil ||
		errors.Is(err, errReportArguments) {
		t.Fatalf("verification failure = %v", err)
	}
	if output.Len() != 0 {
		t.Fatalf("unexpected output: %s", &output)
	}
}
