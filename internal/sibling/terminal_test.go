//go:build windows

package sibling

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Microsoft/hcsshim/internal/cow"
	hcsschema "github.com/Microsoft/hcsshim/internal/hcs/schema2"
)

type terminalTestHost struct {
	process *terminalTestProcess
	started chan *hcsschema.ProcessParameters
}

func (*terminalTestHost) OS() string  { return "linux" }
func (*terminalTestHost) IsOCI() bool { return false }
func (h *terminalTestHost) CreateProcess(_ context.Context, config interface{}) (cow.Process, error) {
	h.started <- config.(*hcsschema.ProcessParameters)
	return h.process, nil
}

type terminalTestProcess struct {
	cow.Process
	input        *io.PipeReader
	stdin        *io.PipeWriter
	stdout       *io.PipeReader
	output       *io.PipeWriter
	exited       chan struct{}
	closed       chan struct{}
	stdinClosed  chan struct{}
	inputWriting chan struct{}
	killed       chan error
	resize       func()
	exitOnce     sync.Once
	stdinOnce    sync.Once
	writeOnce    sync.Once
}

func newTerminalTestProcess(t *testing.T) *terminalTestProcess {
	t.Helper()
	input, stdin := io.Pipe()
	stdout, output := io.Pipe()
	p := &terminalTestProcess{
		input: input, stdin: stdin, stdout: stdout, output: output,
		exited: make(chan struct{}), closed: make(chan struct{}),
		stdinClosed: make(chan struct{}), inputWriting: make(chan struct{}),
		killed: make(chan error, 1),
	}
	t.Cleanup(func() {
		p.exit()
		_ = stdin.Close()
		_ = stdout.Close()
		_ = output.Close()
	})
	return p
}

func (p *terminalTestProcess) exit() {
	p.exitOnce.Do(func() {
		close(p.exited)
		_ = p.input.Close()
	})
}

func (p *terminalTestProcess) Pid() int               { return 1 }
func (p *terminalTestProcess) Wait() error            { <-p.exited; return nil }
func (p *terminalTestProcess) ExitCode() (int, error) { return 0, nil }
func (p *terminalTestProcess) Close() error {
	close(p.closed)
	return errors.Join(p.stdin.Close(), p.stdout.Close())
}
func (p *terminalTestProcess) CloseStdin(context.Context) error {
	p.stdinOnce.Do(func() { close(p.stdinClosed) })
	return p.stdin.Close()
}
func (p *terminalTestProcess) CloseStdout(context.Context) error { return p.stdout.Close() }
func (p *terminalTestProcess) ResizeConsole(context.Context, uint16, uint16) error {
	if p.resize != nil {
		p.resize()
	}
	return nil
}
func (p *terminalTestProcess) Kill(ctx context.Context) (bool, error) {
	p.killed <- ctx.Err()
	p.exit()
	_ = p.output.Close()
	return true, nil
}
func (p *terminalTestProcess) Stdio() (io.Writer, io.Reader, io.Reader) {
	return terminalTestInput{p}, p.stdout, nil
}

type terminalTestInput struct{ process *terminalTestProcess }

func (w terminalTestInput) Write(b []byte) (int, error) {
	w.process.writeOnce.Do(func() { close(w.process.inputWriting) })
	return w.process.stdin.Write(b)
}
func (w terminalTestInput) Close() error { return w.process.stdin.Close() }

type terminalTestConn struct {
	net.Conn
	readStopped chan struct{}
}

func (c terminalTestConn) SetReadDeadline(deadline time.Time) error {
	close(c.readStopped)
	return c.Conn.SetReadDeadline(deadline)
}

func terminalTestReceive[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case value := <-ch:
		return value
	case <-time.After(10 * time.Second):
		t.Fatal("terminal operation did not complete")
		var zero T
		return zero
	}
}

func startTerminalTest(t *testing.T, p *terminalTestProcess, options ShellSessionOptions) (net.Conn, context.CancelFunc, <-chan error, <-chan struct{}, *hcsschema.ProcessParameters) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	server, client := net.Pipe()
	t.Cleanup(func() { cancel(); _ = client.Close(); _ = server.Close() })
	if err := client.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	host := &terminalTestHost{process: p, started: make(chan *hcsschema.ProcessParameters, 1)}
	done := make(chan error, 1)
	readStopped := make(chan struct{})
	go func() {
		done <- ServeShellSession(ctx, host, terminalTestConn{server, readStopped}, options)
	}()
	if err := WriteTerminalFrame(client, TerminalResizeFrame, []byte{120, 0, 40, 0}); err != nil {
		t.Fatal(err)
	}
	return client, cancel, done, readStopped, terminalTestReceive(t, host.started)
}

func TestShellSessionPreservesFinalOutput(t *testing.T) {
	for _, directory := range []string{"/", "/run/dtb-exec"} {
		t.Run(directory, func(t *testing.T) {
			p := newTerminalTestProcess(t)
			client, _, done, _, spec := startTerminalTest(t, p, ShellSessionOptions{
				Name: "workload", Directory: directory, ToolsDirectory: "/tools",
			})
			if spec.WorkingDirectory != directory || !spec.EmulateConsole ||
				spec.Environment["TERM"] != "xterm-256color" ||
				!strings.HasPrefix(spec.Environment["PATH"], "/tools:") ||
				spec.ConsoleSize[0] != 40 || spec.ConsoleSize[1] != 120 {
				t.Fatalf("shell settings changed: %+v", spec)
			}
			tailDone := make(chan error, 1)
			go func() {
				<-p.stdinClosed
				_, err := io.WriteString(p.output, "final output after exit\r\n")
				tailDone <- errors.Join(err, p.output.Close())
			}()
			p.exit()
			output, err := io.ReadAll(client)
			if err != nil || string(output) != "final output after exit\r\n" {
				t.Fatalf("lost final output: %q, %v", output, err)
			}
			if err := terminalTestReceive(t, tailDone); err != nil {
				t.Fatal(err)
			}
			if err := terminalTestReceive(t, done); err != nil {
				t.Fatal(err)
			}
			terminalTestReceive(t, p.closed)
		})
	}
}

func TestShellSessionJoinsResizeBeforeProcessClose(t *testing.T) {
	p := newTerminalTestProcess(t)
	entered, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })
	p.resize = func() { close(entered); <-release }
	client, _, done, readStopped, _ := startTerminalTest(t, p, ShellSessionOptions{})
	if err := WriteTerminalFrame(client, TerminalResizeFrame, []byte{80, 0, 24, 0}); err != nil {
		t.Fatal(err)
	}
	terminalTestReceive(t, entered)
	p.exit()
	_ = p.output.Close()
	terminalTestReceive(t, readStopped)
	select {
	case <-p.closed:
		t.Fatal("process closed while resize still borrowed it")
	default:
	}
	releaseOnce.Do(func() { close(release) })
	if err := terminalTestReceive(t, done); err != nil {
		t.Fatal(err)
	}
	terminalTestReceive(t, p.closed)
}

func TestShellSessionExitUnblocksInput(t *testing.T) {
	p := newTerminalTestProcess(t)
	client, _, done, _, _ := startTerminalTest(t, p, ShellSessionOptions{})
	if err := WriteTerminalFrame(client, TerminalInputFrame, []byte("first")); err != nil {
		t.Fatal(err)
	}
	terminalTestReceive(t, p.inputWriting)
	if err := WriteTerminalFrame(client, TerminalInputFrame, []byte("blocked")); err != nil {
		t.Fatal(err)
	}
	p.exit()
	_ = p.output.Close()
	if err := terminalTestReceive(t, done); err != nil && !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(err)
	}
	terminalTestReceive(t, p.closed)
}

func TestShellSessionCancellationJoinsKill(t *testing.T) {
	for _, disconnect := range []bool{false, true} {
		t.Run(map[bool]string{false: "parent", true: "disconnect"}[disconnect], func(t *testing.T) {
			p := newTerminalTestProcess(t)
			client, cancel, done, _, _ := startTerminalTest(t, p, ShellSessionOptions{})
			if disconnect {
				_ = client.Close()
			} else {
				cancel()
			}
			if err := terminalTestReceive(t, p.killed); err != nil {
				t.Fatalf("kill received canceled context: %v", err)
			}
			if err := terminalTestReceive(t, done); err != nil {
				t.Fatal(err)
			}
			terminalTestReceive(t, p.closed)
		})
	}
}

func TestShellSessionOutputDeadline(t *testing.T) {
	p := newTerminalTestProcess(t)
	_, _, done, _, _ := startTerminalTest(t, p, ShellSessionOptions{})
	written := make(chan error, 1)
	go func() {
		_, err := io.WriteString(p.output, "client is not reading")
		written <- errors.Join(err, p.output.Close())
	}()
	if err := terminalTestReceive(t, written); err != nil {
		t.Fatal(err)
	}
	p.exit()
	if err := terminalTestReceive(t, done); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("blocked output deadline not reported: %v", err)
	}
	terminalTestReceive(t, p.closed)
}

func TestShellSessionHostControlDoesNotAccessGuest(t *testing.T) {
	server, client := net.Pipe()
	defer client.Close()
	if err := client.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	called := false
	go func() {
		done <- ServeShellSession(context.Background(), nil, server, ShellSessionOptions{
			Name: "workload",
			Seal: func(mask uint64) (string, error) {
				called = mask == 1
				return "test-vm", nil
			},
		})
	}()
	if err := WriteTerminalFrame(client, PartitionSealFrame, []byte{1, 1, 0, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	result, err := readPartitionSealResult(client, "workload", 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := terminalTestReceive(t, done); err != nil {
		t.Fatal(err)
	}
	if !called || result.VMID != "test-vm" || result.Outcome != "completed" {
		t.Fatalf("host control was not completed: %+v", result)
	}
}

func TestTerminalFrameWriteBounds(t *testing.T) {
	var frame bytes.Buffer
	if err := WriteTerminalFrame(&frame, TerminalInputFrame, make([]byte, 65536)); err == nil || frame.Len() != 0 {
		t.Fatal("oversized frame was written")
	}
	if err := WriteTerminalFrame(terminalShortWriter{}, TerminalInputFrame, []byte("input")); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("short write not reported: %v", err)
	}
}

func TestShellSessionControlOnlyRejectsGuestShell(t *testing.T) {
	server, client := net.Pipe()
	defer client.Close()
	if err := client.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- ServeShellSession(context.Background(), nil, server, ShellSessionOptions{Name: "diode"})
	}()
	if err := WriteTerminalFrame(client, TerminalResizeFrame, []byte{80, 0, 24, 0}); err != nil {
		t.Fatal(err)
	}
	output, err := io.ReadAll(client)
	if err != nil || !strings.Contains(string(output), "no guest shell") {
		t.Fatalf("control-only shell rejection = %q, %v", output, err)
	}
	if err := terminalTestReceive(t, done); err == nil || !strings.Contains(err.Error(), "host control only") {
		t.Fatalf("control-only endpoint accepted a guest shell: %v", err)
	}
}

type terminalShortWriter struct{}

func (terminalShortWriter) Write(b []byte) (int, error) { return len(b) - 1, nil }
