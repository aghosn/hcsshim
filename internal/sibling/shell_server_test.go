//go:build windows

package sibling

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
	"github.com/Microsoft/go-winio/pkg/guid"
)

type shellAcceptResult struct {
	conn net.Conn
	err  error
}

type shellTestListener struct {
	results  chan shellAcceptResult
	closed   chan struct{}
	once     sync.Once
	closeErr error
}

func newShellTestListener() *shellTestListener {
	return &shellTestListener{results: make(chan shellAcceptResult, 1), closed: make(chan struct{})}
}

func (l *shellTestListener) Accept() (net.Conn, error) {
	select {
	case result := <-l.results:
		return result.conn, result.err
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *shellTestListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return l.closeErr
}

func (l *shellTestListener) Addr() net.Addr { return &net.UnixAddr{Name: "test", Net: "pipe"} }

func shellTestContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func closeTestShellServer(t *testing.T, server *ShellServer) {
	t.Helper()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.CloseAndWait(ctx); err != nil {
			t.Error(err)
		}
	})
}

func TestShellServerPartialAcquisitionClosesWithoutServing(t *testing.T) {
	stop, diode := newShellTestListener(), newShellTestListener()
	failure := errors.New("workload pipe busy")
	served := make(chan struct{}, 1)
	handler := func(context.Context, net.Conn) { served <- struct{}{} }
	server, err := newShellServer(shellTestContext(t), []ShellEndpoint{
		{Name: "diode", Serve: handler}, {Name: "workload", Serve: handler},
	}, func(error) {}, func(path string) (net.Listener, error) {
		switch path {
		case "stop":
			return stop, nil
		case "diode":
			return diode, nil
		default:
			return nil, failure
		}
	})
	if server != nil || !errors.Is(err, failure) {
		t.Fatalf("server=%v error=%v", server, err)
	}
	for _, listener := range []*shellTestListener{stop, diode} {
		select {
		case <-listener.closed:
		default:
			t.Fatal("partial acquisition leaked a pipe")
		}
	}
	select {
	case <-served:
		t.Fatal("served a partially acquired pair")
	default:
	}
}

func TestShellServerCloseDisconnectsWithoutAbandoningJoinedHandlers(t *testing.T) {
	listener := newShellTestListener()
	parent := shellTestContext(t)
	started, canceled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	server, err := newShellServer(parent, []ShellEndpoint{{
		Name: "workload",
		Serve: func(ctx context.Context, conn net.Conn) {
			close(started)
			<-ctx.Done()
			close(canceled)
			<-release
		},
	}}, nil, func(path string) (net.Listener, error) {
		if path != "workload" {
			t.Errorf("containerd-owned server acquired a lifecycle pipe: %s", path)
		}
		return listener, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	closeTestShellServer(t, server)
	guest, client := net.Pipe()
	defer client.Close()
	if err := client.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	listener.results <- shellAcceptResult{conn: guest}
	select {
	case <-started:
	case <-parent.Done():
		t.Fatal("handler did not start")
	}
	closed := make(chan error, 1)
	go func() { closed <- server.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-parent.Done():
		t.Fatal("Close waited for a guest handler")
	}
	select {
	case <-canceled:
	case <-parent.Done():
		t.Fatal("guest execution was not canceled")
	}
	if _, err := client.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("client remained connected: %v", err)
	}
	expired, cancel := context.WithCancel(context.Background())
	cancel()
	if err := server.CloseAndWait(expired); !errors.Is(err, context.Canceled) {
		t.Fatalf("claimed drainage while handler still borrows its VM: %v", err)
	}
	releaseOnce.Do(func() { close(release) })
	if err := server.CloseAndWait(parent); err != nil {
		t.Fatalf("could not finish a previously incomplete drain: %v", err)
	}
}

func TestShellServerStopAndAcceptFailureReachOwner(t *testing.T) {
	for _, explicitStop := range []bool{false, true} {
		name := "accept failure"
		if explicitStop {
			name = "explicit stop"
		}
		t.Run(name, func(t *testing.T) {
			parent, cancel := context.WithCancelCause(shellTestContext(t))
			defer cancel(nil)
			listeners := make(map[string]*shellTestListener)
			notified := make(chan error, 1)
			server, err := newShellServer(parent, []ShellEndpoint{{
				Name: "workload", Serve: func(context.Context, net.Conn) {},
			}}, func(cause error) {
				notified <- cause
				cancel(cause)
			}, func(path string) (net.Listener, error) {
				listener := newShellTestListener()
				listeners[path] = listener
				return listener, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			closeTestShellServer(t, server)
			failure := errors.New("attach listener failed")
			if explicitStop {
				stop, client := net.Pipe()
				defer client.Close()
				listeners["stop"].results <- shellAcceptResult{conn: stop}
			} else {
				listeners["workload"].results <- shellAcceptResult{err: failure}
			}
			if err := server.Wait(); (explicitStop && err != nil) || (!explicitStop && !errors.Is(err, failure)) {
				t.Fatalf("unexpected owner result: %v", err)
			}
			select {
			case err := <-notified:
				if (explicitStop && err != nil) || (!explicitStop && !errors.Is(err, failure)) {
					t.Fatalf("unexpected cancellation cause: %v", err)
				}
			case <-shellTestContext(t).Done():
				t.Fatal("owner was not notified before cancellation")
			}
			if err := server.CloseAndWait(shellTestContext(t)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

type lateShellListener struct {
	*shellTestListener
	entered chan struct{}
}

func (l *lateShellListener) Accept() (net.Conn, error) {
	close(l.entered)
	result := <-l.results
	return result.conn, result.err
}

func TestShellServerCancellationClosesConnectionAcceptedAfterSweep(t *testing.T) {
	listener := &lateShellListener{shellTestListener: newShellTestListener(), entered: make(chan struct{})}
	served := make(chan struct{}, 1)
	ctx := shellTestContext(t)
	server, err := newShellServer(ctx, []ShellEndpoint{{
		Name: "diode", Serve: func(context.Context, net.Conn) { served <- struct{}{} },
	}}, nil, func(string) (net.Listener, error) { return listener, nil })
	if err != nil {
		t.Fatal(err)
	}
	closeTestShellServer(t, server)
	select {
	case <-listener.entered:
	case <-ctx.Done():
		t.Fatal("accept did not start")
	}
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	guest, client := net.Pipe()
	defer client.Close()
	if err := client.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	listener.results <- shellAcceptResult{conn: guest}
	if err := server.CloseAndWait(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("late connection escaped cleanup: %v", err)
	}
	select {
	case <-served:
		t.Fatal("handler borrowed a VM after cancellation")
	default:
	}
}

func TestShellServerPreservesParentAndCleanupFailures(t *testing.T) {
	parent, cancel := context.WithCancelCause(shellTestContext(t))
	defer cancel(nil)
	failure := errors.New("VM exited")
	closeFailure := errors.New("pipe close failed")
	listener := newShellTestListener()
	listener.closeErr = closeFailure
	server, err := newShellServer(parent, []ShellEndpoint{{
		Name: "diode", Serve: func(context.Context, net.Conn) {},
	}}, nil, func(string) (net.Listener, error) { return listener, nil })
	if err != nil {
		t.Fatal(err)
	}

	cancel(failure)
	if !errors.Is(server.Wait(), failure) {
		t.Fatal("lost the owner's cancellation cause")
	}
	for range 2 {
		if err := server.CloseAndWait(shellTestContext(t)); !errors.Is(err, closeFailure) {
			t.Fatalf("cleanup failure was lost on retry: %v", err)
		}
	}
}

func TestShellServerExplicitStopCannotHideWrappedOwnerCancellation(t *testing.T) {
	parent, cancel := context.WithCancelCause(shellTestContext(t))
	defer cancel(nil)
	failure := errors.Join(errors.New("owner failed"), context.Canceled)
	stop := newShellTestListener()
	server, err := newShellServer(parent, []ShellEndpoint{{
		Name: "workload", Serve: func(context.Context, net.Conn) {},
	}}, func(error) { cancel(failure) }, func(path string) (net.Listener, error) {
		if path == "stop" {
			return stop, nil
		}
		return newShellTestListener(), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	closeTestShellServer(t, server)
	request, client := net.Pipe()
	defer client.Close()
	stop.results <- shellAcceptResult{conn: request}
	if err := server.Wait(); !errors.Is(err, failure) {
		t.Fatalf("explicit stop suppressed the owner's failure: %v", err)
	}
}

func TestShellServerStopOnlyReleasesPipeAndResetsBetweenRuns(t *testing.T) {
	id, err := guid.NewV4()
	if err != nil {
		t.Fatal(err)
	}
	path := `\\.\pipe\hcsshim-stop-test-` + id.String()
	for attempt := range 3 {
		ctx := shellTestContext(t)
		notified := make(chan error, 1)
		server, err := newShellServer(ctx, nil, func(cause error) { notified <- cause },
			func(logicalPath string) (net.Listener, error) {
				if logicalPath != "stop" {
					t.Errorf("unexpected launch endpoint: %s", logicalPath)
				}
				return winio.ListenPipe(path, nil)
			})
		if err != nil {
			t.Fatal(err)
		}
		closeTestShellServer(t, server)
		select {
		case <-server.Stopped():
			t.Fatal("new launch inherited the previous stop")
		default:
		}
		if attempt == 0 {
			if err := server.CloseAndWait(ctx); err != nil {
				t.Fatal(err)
			}
			continue
		}
		timeout := 5 * time.Second
		client, err := winio.DialPipe(path, &timeout)
		if err != nil {
			t.Fatal(err)
		}
		if err := client.Close(); err != nil {
			t.Fatal(err)
		}
		if err := server.Wait(); err != nil {
			t.Fatal(err)
		}
		if err := <-notified; err != nil {
			t.Fatal(err)
		}
		if err := server.CloseAndWait(ctx); err != nil {
			t.Fatal(err)
		}
	}
}
