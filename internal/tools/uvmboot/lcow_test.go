//go:build windows

package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/urfave/cli"
)

func lcowTestContext(t *testing.T, args ...string) *cli.Context {
	t.Helper()
	global := flag.NewFlagSet("global", flag.ContinueOnError)
	for _, f := range []cli.Flag{
		cli.Uint64Flag{Name: cpusArgName, Value: 2},
		cli.Uint64Flag{Name: memoryArgName},
		cli.StringFlag{Name: vmCPUsArgName},
		cli.StringFlag{Name: vmMemoryArgName},
		cli.IntFlag{Name: countArgName, Value: 1},
		cli.IntFlag{Name: parallelArgName, Value: 1},
	} {
		f.Apply(global)
	}
	parent := cli.NewContext(cli.NewApp(), global, nil)
	set := flag.NewFlagSet("lcow", flag.ContinueOnError)
	for _, f := range lcowCommand.Flags {
		f.Apply(set)
	}
	if err := set.Parse(args); err != nil {
		t.Fatal(err)
	}
	return cli.NewContext(cli.NewApp(), set, parent)
}

func lcowWorkerTestContext(t *testing.T) (*cli.Context, context.Context) {
	t.Helper()
	c := lcowTestContext(t)
	for _, name := range []string{countArgName, parallelArgName} {
		if err := c.GlobalSet(name, "2"); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return c, ctx
}

func TestLCOWWorkerFailureCancelsPeerWithoutLosingCause(t *testing.T) {
	c, parent := lcowWorkerTestContext(t)
	ctx, cancel := context.WithCancelCause(parent)
	defer cancel(nil)
	peerStarted := make(chan struct{})
	peerCause := make(chan error, 1)
	failure := errors.New("diode setup failed")
	err := runLCOWWorkers(testLaunchOptions(t, c), ctx, cancel, false, func(ctx context.Context, id string) error {
		if id == "uvmboot-0" {
			<-peerStarted
			return failure
		}
		close(peerStarted)
		<-ctx.Done()
		peerCause <- context.Cause(ctx)
		return ctx.Err()
	})
	if !errors.Is(err, failure) || !errors.Is(<-peerCause, failure) {
		t.Fatalf("lost original VM failure or failed to cancel peer: %v", err)
	}
}

func TestLCOWWorkersPreserveIndependentAndWorkloadOwnedLifetimes(t *testing.T) {
	for _, owned := range []bool{false, true} {
		name := "independent"
		if owned {
			name = "workload-owned"
		}
		t.Run(name, func(t *testing.T) {
			c, parent := lcowWorkerTestContext(t)
			ctx, cancel := context.WithCancelCause(parent)
			defer cancel(nil)
			var cancelRun context.CancelCauseFunc
			if owned {
				cancelRun = cancel
			}
			err := runLCOWWorkers(testLaunchOptions(t, c), ctx, cancelRun, owned, func(ctx context.Context, id string) error {
				if owned && id == "uvmboot-0" {
					<-ctx.Done()
				}
				return nil
			})
			if err != nil || (owned && !errors.Is(context.Cause(ctx), context.Canceled)) ||
				(!owned && ctx.Err() != nil) {
				t.Fatalf("changed worker lifetime: error=%v cause=%v", err, context.Cause(ctx))
			}
		})
	}
}

func TestLCOWWorkersPreserveExternalStopFailure(t *testing.T) {
	c, parent := lcowWorkerTestContext(t)
	ctx, cancel := context.WithCancelCause(parent)
	defer cancel(nil)
	failure := errors.Join(errors.New("stop listener failed"), context.Canceled)
	cancel(failure)
	err := runLCOWWorkers(testLaunchOptions(t, c), ctx, cancel, false, func(ctx context.Context, _ string) error {
		return ctx.Err()
	})
	if !errors.Is(err, failure) {
		t.Fatalf("stop failure replaced by worker cancellation: %v", err)
	}
}

func TestLCOWIndependentFailureDoesNotCancelOtherWorkers(t *testing.T) {
	c, ctx := lcowWorkerTestContext(t)
	failure := errors.New("independent VM failed")
	err := runLCOWWorkers(testLaunchOptions(t, c), ctx, nil, false, func(ctx context.Context, id string) error {
		if id == "uvmboot-0" {
			return failure
		}
		return ctx.Err()
	})
	if !errors.Is(err, failure) || ctx.Err() != nil {
		t.Fatalf("changed independent VM failure handling: error=%v context=%v", err, ctx.Err())
	}
}

func TestLCOWCleanupHasIndependentBudgetAndPreservesFailure(t *testing.T) {
	failure := errors.New("resource release failed")
	called := false
	err := cleanupLCOWResources(func(ctx context.Context) error {
		called = true
		if ctx.Err() != nil {
			t.Fatalf("cleanup inherited cancellation: %v", ctx.Err())
		}
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("cleanup has no bound")
		}
		return failure
	})
	if !called || !errors.Is(err, failure) {
		t.Fatalf("resource cleanup was skipped or lost its error: %v", err)
	}
}

func TestValidatedGuestNeverSuppressesFailure(t *testing.T) {
	failure := errors.New("guest process exited with exit code 1")
	for _, sharedMemory := range []bool{false, true} {
		for _, markerVerified := range []bool{false, true} {
			if err := lcowLifecycleResult(failure, sharedMemory, markerVerified, true); !errors.Is(err, failure) {
				t.Fatalf("lost validated guest error with sharedMemory=%v markerVerified=%v: %v",
					sharedMemory, markerVerified, err)
			}
		}
	}
	if err := lcowLifecycleResult(nil, true, true, true); err != nil {
		t.Fatal(err)
	}
	if err := lcowLifecycleResult(failure, true, true, false); err != nil {
		t.Fatalf("changed legacy verified-proof behavior: %v", err)
	}
	if err := lcowLifecycleResult(failure, true, false, false); !errors.Is(err, failure) {
		t.Fatalf("lost legacy unverified-proof error: %v", err)
	}
	if err := lcowLifecycleResult(failure, false, false, false); err != nil {
		t.Fatalf("changed legacy non-proof behavior: %v", err)
	}
}

func TestLCOWRejectsRetiredFlagsBeforeDispatch(t *testing.T) {
	for _, name := range []string{
		"network-benchmark-script", "network-benchmark-vsock-directory",
		"network-benchmark-smt-off-placement", "storage-benchmark-script",
		"storage-benchmark-smoke", "storage-benchmark-latency",
		"sibling-openshell-bundle",
	} {
		for _, protected := range []bool{false, true} {
			mode := "ordinary"
			if protected {
				mode = "protected"
			}
			t.Run(name+"/"+mode, func(t *testing.T) {
				dispatched := false
				command := lcowCommand
				command.Action = func(*cli.Context) error { dispatched = true; return nil }
				app := cli.NewApp()
				app.Writer, app.ErrWriter = io.Discard, io.Discard
				app.ExitErrHandler = func(*cli.Context, error) {}
				app.Commands = []cli.Command{command}
				args := []string{"uvmboot", "lcow"}
				if protected {
					args = append(args, "--protected-shared-memory")
				}
				err := app.Run(append(args, "--"+name))
				if err == nil || !strings.Contains(err.Error(), "flag provided but not defined") || dispatched {
					t.Fatalf("error=%v dispatched=%v", err, dispatched)
				}
			})
		}
	}
}
