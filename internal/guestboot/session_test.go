//go:build windows

package guestboot

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
	"github.com/Microsoft/go-winio/pkg/guid"
)

func TestPersistentGuestControl(t *testing.T) {
	for _, cleanupFailure := range []bool{false, true} {
		t.Run(map[bool]string{false: "stop", true: "cleanup failure"}[cleanupFailure], func(t *testing.T) {
			root := t.TempDir()
			id, err := guid.NewV4()
			if err != nil {
				t.Fatal(err)
			}
			state := &Session{Version: 1, SystemID: id.String(), Phase: "running",
				Plan:      &Plan{ProcessorCount: 4, MemoryMB: 130, StateDirectory: root},
				Directory: root, Console: filepath.Join(root, "console.log")}
			if err := writeSession(root, state); err != nil {
				t.Fatal(err)
			}
			listener, err := winio.ListenPipe(controlPipe(state.SystemID), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			console := make(chan error, 1)
			joined := false
			cleanups := 0
			done := make(chan error, 1)
			go func() {
				done <- serveControl(ctx, listener, state, make(chan error), console, &joined,
					func() error { return writeSession(root, state) }, func() error {
						cleanups++
						if cleanupFailure {
							return errors.New("injected cleanup failure")
						}
						return nil
					})
			}()
			// A console disconnect is not a request to stop or a readiness verdict.
			console <- nil
			for i := 0; i < 2; i++ {
				status, err := Status(root)
				if err != nil || status.Phase != "running" || status.Plan.ProcessorCount != 4 {
					t.Fatalf("guest did not remain running: %+v %v", status, err)
				}
			}
			status, stopErr := Stop(root)
			if cleanupFailure {
				if stopErr == nil || !strings.Contains(stopErr.Error(), "injected cleanup failure") {
					t.Fatalf("stop hid cleanup failure: %+v %v", status, stopErr)
				}
			} else if stopErr != nil || status.Phase != "stopped" {
				t.Fatalf("stop failed: %+v %v", status, stopErr)
			}
			select {
			case err := <-done:
				if (err != nil) != cleanupFailure || cleanups != 1 {
					t.Fatalf("incorrect cleanup: calls=%d error=%v", cleanups, err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("runner did not exit after stop")
			}
			saved, err := readSession(root)
			if err != nil || saved.Phase != status.Phase {
				t.Fatalf("stop was not persisted: %+v %v", saved, err)
			}
		})
	}
}

func TestPersistentGuestExitAndConsoleFailure(t *testing.T) {
	for _, source := range []string{"guest", "console"} {
		t.Run(source, func(t *testing.T) {
			id, err := guid.NewV4()
			if err != nil {
				t.Fatal(err)
			}
			listener, err := winio.ListenPipe(controlPipe(id.String()), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			exited, console := make(chan error, 1), make(chan error, 1)
			if source == "guest" {
				exited <- nil
			} else {
				console <- errors.New("injected log write failure")
			}
			joined := false
			err = serveControl(ctx, listener, &Session{}, exited, console, &joined,
				func() error { return nil }, func() error { return nil })
			if err == nil || (source == "console" && !strings.Contains(err.Error(), "injected log write failure")) {
				t.Fatalf("unexpected infrastructure exit accepted: %v", err)
			}
		})
	}
}

func TestGuestSessionLockSurvivesProcessRestart(t *testing.T) {
	root := t.TempDir()
	first, err := lockSession(root, "guest.lock")
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	if second, err := lockSession(root, "guest.lock"); err == nil {
		second.Close()
		t.Fatal("two runners acquired the same session")
	}
	first.Close()
	if _, err := os.Stat(filepath.Join(root, "guest.lock")); err != nil {
		t.Fatal(err)
	}
	restarted, err := lockSession(root, "guest.lock")
	if err != nil {
		t.Fatalf("stale lock file prevented a restart: %v", err)
	}
	restarted.Close()
}

func TestGuestStatePublicationWithConcurrentReaders(t *testing.T) {
	root := t.TempDir()
	id, err := guid.NewV4()
	if err != nil {
		t.Fatal(err)
	}
	state := &Session{Version: 1, SystemID: id.String(), Phase: "starting", Plan: &Plan{}}
	if err := writeSession(root, state); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		for {
			if _, err := readSession(root); err != nil {
				done <- err
				return
			}
			select {
			case <-stop:
				done <- nil
				return
			default:
			}
		}
	}()
	defer func() {
		close(stop)
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	for i := 0; i < 100; i++ {
		state.Phase = "running"
		if err := writeSession(root, state); err != nil {
			t.Fatal(err)
		}
	}
}
