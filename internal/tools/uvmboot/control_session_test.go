//go:build windows

package main

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/Microsoft/hcsshim/internal/sibling"
	"github.com/Microsoft/hcsshim/internal/uvm"
)

func TestProtectedControlSessionLeaseFollowsCleanup(t *testing.T) {
	for _, unknown := range []bool{false, true} {
		t.Run(map[bool]string{false: "released", true: "unknown create"}[unknown], func(t *testing.T) {
			path := filepath.Join(t.TempDir(), sibling.ControlSessionFilename)
			vms := map[string]string{"workload": "owned-workload"}
			session, err := sibling.NewControlSession(path, sibling.ControlOwnerHCS, vms)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = session.Close() })
			ctx, cancel := context.WithCancelCause(context.Background())
			pair := &protectedSiblingPair{
				ctx: ctx, cancel: cancel, stopWatch: func() {}, controlSession: session,
			}
			if unknown {
				pair.workers = []*protectedSiblingVM{{
					attempted: true, options: uvm.NewDefaultOptionsLCOW("unobserved-vm", ""),
				}}
			}
			t.Cleanup(func() {
				protectedSiblingRetained.Lock()
				defer protectedSiblingRetained.Unlock()
				for i, retained := range protectedSiblingRetained.pairs {
					if retained == pair {
						protectedSiblingRetained.pairs = append(protectedSiblingRetained.pairs[:i], protectedSiblingRetained.pairs[i+1:]...)
						break
					}
				}
			})
			if err := pair.cleanup(); (err != nil) != unknown {
				t.Fatalf("unexpected cleanup result: %v", err)
			}
			replacement, err := sibling.NewControlSession(path, sibling.ControlOwnerHCS, vms)
			if replacement != nil {
				_ = replacement.Close()
			}
			if (err != nil) != unknown {
				t.Fatalf("control-session lease did not follow cleanup ownership: %v", err)
			}
		})
	}
}
