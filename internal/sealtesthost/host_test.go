//go:build windows

package sealtesthost

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIRejectsArgumentsBeforeDispatch(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"unknown"},
		{"inventory", "--session", ""},
		{"inventory", "--phase", "before"},
		{"check-port-pool", "--partition-id", "0"},
		{"prepare", "--session", filepath.Join(t.TempDir(), "journal.json"), "--case", mapContiguous},
		{"probe", "--session", "journal.json", "--case", mapContiguous, "--phase", "after",
			"--expected-mask", "0x10000002f", "--seal-receipt", "receipt"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			var stderr bytes.Buffer
			err := runCLI(args, io.Discard, &stderr, func(options, io.Writer, io.Writer) error {
				t.Fatal("invalid arguments reached native dispatch")
				return nil
			})
			if !errors.Is(err, ErrArguments) || !strings.Contains(stderr.String(), "uvmboot diagnostic sealtest") {
				t.Fatalf("missing usage failure: err=%v stderr=%s", err, &stderr)
			}
		})
	}
}

func TestCLIHelpDoesNotDispatch(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"inventory", "--help"}} {
		var stdout bytes.Buffer
		err := runCLI(args, &stdout, nil, func(options, io.Writer, io.Writer) error {
			t.Fatal("help reached native dispatch")
			return nil
		})
		if err != nil || !strings.Contains(stdout.String(), "fund-port-pool") {
			t.Fatalf("missing help: err=%v stdout=%s", err, &stdout)
		}
	}
}

func TestCLIPreservesNativeResultAndStreams(t *testing.T) {
	nativeFailure := errors.New("native outcome uncertain")
	for _, failure := range []error{nil, nativeFailure} {
		var stdout, stderr bytes.Buffer
		called := false
		err := runCLI([]string{"check-port-pool", "--partition-id", "42"}, &stdout, &stderr,
			func(o options, out, errOut io.Writer) error {
				called = true
				if o.command != "check-port-pool" || o.partition != 42 || out != &stdout || errOut != &stderr {
					t.Fatalf("lost command or stream binding: %+v", o)
				}
				return failure
			})
		if !called || !errors.Is(err, failure) || errors.Is(err, ErrArguments) {
			t.Fatalf("native outcome changed: called=%v err=%v", called, err)
		}
	}
}

func TestJournalMutationPreservesEvidenceAndUncertainty(t *testing.T) {
	uncertain := errors.New("native result unknown")
	for _, test := range []struct {
		name    string
		failure error
	}{{"completed", nil}, {"uncertain", uncertain}} {
		t.Run(test.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			j, err := openJournal(filepath.Join(t.TempDir(), "journal.json"), true, false, &stdout, &stderr)
			if err != nil {
				t.Fatal(err)
			}
			defer j.file.Close()
			j.sessionData = sessionData{
				Schema: schemaVersion, Partition: 42, Generation: "generation",
				HostBuild: "host", NativeBuild: "native", GuestBuild: "guest",
				Cases: map[string]*prepared{},
			}
			err = j.mutate(selection{Case: ghcbMap, CPU: 3}, "before", "map-ghcb", nil, func(a *attempt) (string, error) {
				data := make([]byte, j.size)
				if _, err := j.file.ReadAt(data, 0); err != nil {
					t.Fatal(err)
				}
				var pending sessionData
				if err := json.Unmarshal(bytes.TrimSpace(data), &pending); err != nil {
					t.Fatal(err)
				}
				if !pending.Tainted || pending.Last == nil || pending.Last.Verdict != "pending" ||
					pending.Last.Partition != 42 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "dispatch attempt=1") {
					t.Fatalf("native call preceded durable intent or dispatch evidence: %s", data)
				}
				return test.name, test.failure
			})
			if !errors.Is(err, test.failure) || j.Tainted != (test.failure != nil) {
				t.Fatalf("uncertainty changed: tainted=%v err=%v", j.Tainted, err)
			}
			var result attempt
			if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if result.Verdict != test.name || result.Selection.CPU != 3 || !bytes.HasSuffix(stdout.Bytes(), []byte("\n")) {
				t.Fatalf("completion evidence lost: %s", &stdout)
			}
		})
	}
}
