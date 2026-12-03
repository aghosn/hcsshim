//go:build windows

package sibling

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"

	"github.com/Microsoft/go-winio"
	"github.com/Microsoft/hcsshim/internal/log"
)

type ShellEndpoint struct {
	Name  string
	Serve func(context.Context, net.Conn)
}

// ShellServer owns attach listeners and sessions, not VMs. Close stops admission
// without waiting for guest work; CloseAndWait also joins every handler before
// an owner releases borrowed VMs. A stop callback must not join this server.
type ShellServer struct {
	ctx       context.Context
	cancel    context.CancelCauseFunc
	listeners []net.Listener
	mu        sync.Mutex
	closing   bool
	conns     map[net.Conn]struct{}
	wg        sync.WaitGroup
	done      chan struct{}
	stopped   chan struct{}
	closeOnce sync.Once
	closeErr  error
	onStop    func(error)
}

// NewShellServer acquires all endpoints before serving. A nonnil onStop also
// acquires the session stop pipe; containerd-owned pairs omit it and retain CRI
// lifecycle ownership. Stop and unexpected accept failures notify onStop.
// An ordinary launch may acquire only stop here and publish role endpoints later.
func NewShellServer(parent context.Context, session *ControlSession, endpoints []ShellEndpoint, onStop func(error)) (*ShellServer, error) {
	return newShellServer(parent, endpoints, onStop, func(name string) (net.Listener, error) {
		path, err := session.Pipe(name)
		if err != nil {
			return nil, err
		}
		return winio.ListenPipe(path, &winio.PipeConfig{
			SecurityDescriptor: "D:P(A;;GA;;;SY)(A;;GA;;;BA)",
		})
	})
}

func newShellServer(parent context.Context, endpoints []ShellEndpoint, onStop func(error),
	listen func(string) (net.Listener, error),
) (*ShellServer, error) {
	names := make(map[string]bool)
	for _, endpoint := range endpoints {
		if (endpoint.Name != "diode" && endpoint.Name != "workload") || names[endpoint.Name] || endpoint.Serve == nil {
			return nil, errors.New("shell server requires unique diode/workload handlers")
		}
		names[endpoint.Name] = true
	}
	if len(endpoints) == 0 && onStop == nil {
		return nil, errors.New("shell server requires a guest endpoint or a stop owner")
	}
	ctx, cancel := context.WithCancelCause(parent)
	s := &ShellServer{
		ctx: ctx, cancel: cancel, conns: make(map[net.Conn]struct{}),
		done: make(chan struct{}), stopped: make(chan struct{}), onStop: onStop,
	}
	paths := make([]string, 0, len(endpoints)+1)
	if onStop != nil {
		paths = append(paths, "stop")
	}
	for _, endpoint := range endpoints {
		paths = append(paths, endpoint.Name)
	}
	for _, path := range paths {
		listener, err := listen(path)
		if err != nil {
			return nil, errors.Join(fmt.Errorf("acquire interactive pipe %s: %w", path, err), s.Close())
		}
		s.listeners = append(s.listeners, listener)
	}
	// Accept loops retain a count while publishing handlers, so Wait cannot
	// race a later Add. The cancellation sweep is part of the same join.
	s.wg.Add(len(s.listeners) + 1)
	offset := 0
	if onStop != nil {
		offset = 1
		go s.acceptStop(s.listeners[0])
	}
	for i, endpoint := range endpoints {
		go s.acceptShells(s.listeners[i+offset], endpoint)
	}
	go func() {
		defer s.wg.Done()
		<-ctx.Done()
		_ = s.Close()
	}()
	go func() {
		s.wg.Wait()
		close(s.done)
	}()
	return s, nil
}

func (s *ShellServer) stop(cause error) {
	if s.onStop != nil {
		s.onStop(cause)
	} else if cause != nil {
		log.G(s.ctx).WithError(cause).Error("sibling attach service failed")
	}
	s.cancel(cause)
}

func (s *ShellServer) acceptStop(listener net.Listener) {
	defer s.wg.Done()
	conn, err := listener.Accept()
	if err != nil {
		if s.ctx.Err() == nil {
			s.stop(fmt.Errorf("stop accept: %w", err))
		}
		return
	}
	if err := conn.Close(); err != nil {
		s.stop(fmt.Errorf("stop connection: %w", err))
		return
	}
	close(s.stopped)
	s.stop(nil)
}

func (s *ShellServer) acceptShells(listener net.Listener, endpoint ShellEndpoint) {
	defer s.wg.Done()
	for {
		conn, err := listener.Accept()
		if err != nil {
			if s.ctx.Err() == nil {
				s.stop(fmt.Errorf("%s attach accept: %w", endpoint.Name, err))
			}
			return
		}
		s.mu.Lock()
		if s.closing || s.ctx.Err() != nil {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.conns[conn] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()
		go func() {
			defer s.wg.Done()
			defer func() {
				_ = conn.Close()
				s.mu.Lock()
				delete(s.conns, conn)
				s.mu.Unlock()
			}()
			endpoint.Serve(s.ctx, conn)
		}()
	}
}

func (s *ShellServer) Done() <-chan struct{} { return s.ctx.Done() }

func (s *ShellServer) Stopped() <-chan struct{} { return s.stopped }

// Wait observes a stop/error without releasing ownership. Only an explicit
// stop can turn cancellation into success, and cannot suppress a racing failure.
func (s *ShellServer) Wait() error {
	<-s.ctx.Done()
	if cause := context.Cause(s.ctx); cause != context.Canceled { //nolint:errorlint // Only the exact sentinel is a normal stop; wrapped cancellation remains a failure.
		return cause
	}
	select {
	case <-s.stopped:
		return nil
	default:
		return context.Cause(s.ctx)
	}
}

func (s *ShellServer) Close() error {
	s.closeOnce.Do(func() {
		s.cancel(nil)
		s.mu.Lock()
		s.closing = true
		listeners := append([]net.Listener(nil), s.listeners...)
		conns := make([]net.Conn, 0, len(s.conns))
		for conn := range s.conns {
			conns = append(conns, conn)
		}
		s.mu.Unlock()
		for _, listener := range listeners {
			s.closeErr = errors.Join(s.closeErr, shellCloseError(listener.Close()))
		}
		for _, conn := range conns {
			s.closeErr = errors.Join(s.closeErr, shellCloseError(conn.Close()))
		}
	})
	return s.closeErr
}

func shellCloseError(err error) error {
	if errors.Is(err, net.ErrClosed) || errors.Is(err, io.ErrClosedPipe) {
		return nil
	}
	return err
}

func (s *ShellServer) CloseAndWait(ctx context.Context) error {
	err := s.Close()
	select {
	case <-s.done:
		return err
	case <-ctx.Done():
		return errors.Join(err, fmt.Errorf("shell handlers not drained: %w", ctx.Err()))
	}
}
