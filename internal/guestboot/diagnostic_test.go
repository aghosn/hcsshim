//go:build windows

package guestboot

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBootDiagnosticPreservesProofResult(t *testing.T) {
	proofFailure := errors.New("console proof or owned cleanup failed")
	for _, test := range []struct {
		name    string
		failure error
	}{{"success", nil}, {"failure", proofFailure}} {
		t.Run(test.name, func(t *testing.T) {
			var stdout bytes.Buffer
			called := false
			err := runBootDiagnostic([]string{"-vmgs", "guest.vmgs", "-sha256", strings.Repeat("a", 64)},
				&stdout, io.Discard,
				func(source, expected, output string, timeout time.Duration, sibling siblingOptions, options bootOptions) (string, error) {
					called = true
					if source != "guest.vmgs" || expected != strings.Repeat("a", 64) || output != "results" ||
						timeout != 90*time.Second || sibling != (siblingOptions{}) ||
						options.CPUs != 1 || options.MemoryMB != 34 || len(options.Markers) != 0 {
						t.Fatalf("incorrect diagnostic defaults: %s %s %s %s %+v %+v", source, expected, output, timeout, sibling, options)
					}
					return `results\owned-run`, test.failure
				})
			if !called || !errors.Is(err, test.failure) {
				t.Fatalf("proof result lost: called=%v err=%v", called, err)
			}
			if !strings.Contains(stdout.String(), `Results: results\owned-run`) {
				t.Fatalf("missing retained evidence path: %s", &stdout)
			}
			if strings.Contains(stdout.String(), "PASS:") != (test.failure == nil) {
				t.Fatalf("incorrect proof outcome: %s", &stdout)
			}
		})
	}
}

func TestBootDiagnosticManifestAndMarkers(t *testing.T) {
	manifest := filepath.Join(t.TempDir(), "manifest.json")
	if err := os.WriteFile(manifest, []byte(`{"guest_arch":"x64","guest_configs":[{
		"isolation_type":{"snp":{}},
		"image":{"snp_linux_direct":{"processor_count":4,"memory_page_count":32768}}
	}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	base := []string{"-vmgs", "image with spaces.vmgs", "-sha256", strings.Repeat("b", 64), "-manifest", manifest}
	var stdout bytes.Buffer
	called := false
	err := runBootDiagnostic(append(append([]string{}, base...), "-marker", "VP 3 ready", "-marker", "AP barrier ready",
		"-output", "custom results", "-timeout", "180s"), &stdout, io.Discard,
		func(source, expected, output string, timeout time.Duration, sibling siblingOptions, options bootOptions) (string, error) {
			called = true
			if source != "image with spaces.vmgs" || output != "custom results" || timeout != 180*time.Second ||
				options.CPUs != 4 || options.MemoryMB != 130 || len(options.Markers) != 2 ||
				options.Markers[0] != "VP 3 ready" || options.Markers[1] != "AP barrier ready" {
				t.Fatalf("manifest or proof options lost: %s %s %s %+v", source, output, timeout, options)
			}
			return "owned-run", nil
		})
	if err != nil || !called || !strings.Contains(stdout.String(), "required readiness markers and cleanup") {
		t.Fatalf("custom proof failed: called=%v err=%v output=%s", called, err, &stdout)
	}
	for _, extra := range [][]string{
		{"-cpus", "1", "-marker", "ready"},
		{"-memory", "34", "-marker", "ready"},
		{},
	} {
		err := runBootDiagnostic(append(append([]string{}, base...), extra...), io.Discard, io.Discard,
			func(string, string, string, time.Duration, siblingOptions, bootOptions) (string, error) {
				t.Fatal("invalid resource/marker combination reached HCS")
				return "", nil
			})
		if !errors.Is(err, ErrDiagnosticArguments) {
			t.Fatalf("invalid manifest options accepted: %v: %v", extra, err)
		}
	}
}

func TestBootDiagnosticRejectsArgumentsBeforeBoot(t *testing.T) {
	base := []string{"-vmgs", "guest.vmgs", "-sha256", strings.Repeat("c", 64)}
	for _, args := range [][]string{
		{},
		{"-vmgs", "guest.vmgs"},
		append(append([]string{}, base...), "-unknown"),
		append(append([]string{}, base...), "unexpected"),
		append(append([]string{}, base...), "-timeout", "14s"),
		append(append([]string{}, base...), "-timeout", "181s"),
		append(append([]string{}, base...), "-cpus", "0"),
		append(append([]string{}, base...), "-cpus", "2"),
		append(append([]string{}, base...), "-marker", ""),
		append(append([]string{}, base...), "-sibling-group", "invalid"),
		append(append([]string{}, base...), "-manifest", filepath.Join(t.TempDir(), "missing.json")),
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			err := runBootDiagnostic(args, io.Discard, io.Discard,
				func(string, string, string, time.Duration, siblingOptions, bootOptions) (string, error) {
					t.Fatal("invalid arguments reached HCS")
					return "", nil
				})
			if !errors.Is(err, ErrDiagnosticArguments) {
				t.Fatalf("expected argument error, got %v", err)
			}
		})
	}
}
