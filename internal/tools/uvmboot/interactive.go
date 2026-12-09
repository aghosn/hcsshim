//go:build windows

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/Microsoft/go-winio"
	"github.com/containerd/console"
	"github.com/urfave/cli"

	"github.com/Microsoft/hcsshim/internal/log"
	"github.com/Microsoft/hcsshim/internal/sibling"
	"github.com/Microsoft/hcsshim/internal/uvm"
)

// Interactive launches publish role endpoints under their saved session identity.
const (
	siblingInteractiveArgName = "sibling-interactive"
	siblingSessionArgName     = "session"
)

var siblingSessionFlag = cli.StringFlag{Name: siblingSessionArgName, Usage: "Saved sibling control session `file` (required; no global endpoint fallback)"}

func siblingSessionPath(c *cli.Context) (string, error) {
	if c.String(siblingSessionArgName) == "" {
		return "", errors.New("--session <file> is required for sibling launch/control")
	}
	return filepath.Abs(c.String(siblingSessionArgName))
}

func loadSiblingSession(c *cli.Context) (*sibling.ControlSessionState, error) {
	path, err := siblingSessionPath(c)
	if err != nil {
		return nil, err
	}
	return sibling.LoadControlSession(path)
}

func newSiblingControlSession(c *launchOptions) (*sibling.ControlSession, error) {
	if c.SiblingSession == "" {
		return nil, errors.New("saved session path is required for sibling launch")
	}
	path, err := filepath.Abs(c.SiblingSession)
	if err != nil {
		return nil, err
	}
	return sibling.NewControlSession(path, sibling.ControlOwnerHCS,
		map[string]string{"diode": "uvmboot-0", "workload": "uvmboot-1"})
}

// The client sends frames: a type byte, a little-endian uint16 length, then
// the payload. The server sends raw terminal output.
const (
	frameInput  = sibling.TerminalInputFrame
	frameResize = sibling.TerminalResizeFrame
)

// siblingInteractive is set from --sibling-interactive.
var siblingInteractive bool

func siblingRoleName(role string) string {
	if role == diodeRole {
		return "diode"
	}
	return "workload"
}

// serveSiblingShells serves shells in vm until a stop request or vm exits.
func serveSiblingShells(ctx context.Context, vm *uvm.UtilityVM, role string, stop <-chan struct{}, session *sibling.ControlSession) (resultErr error) {
	name := siblingRoleName(role)
	server, err := sibling.NewShellServer(ctx, session, []sibling.ShellEndpoint{{
		Name: name,
		Serve: func(ctx context.Context, conn net.Conn) {
			siblingShell(ctx, vm, name, conn)
		},
	}}, nil)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, server.Close()) }()
	fmt.Printf("sibling interactive: %s ready, attach with: uvmboot-shmem.exe attach --session %q %s\n", name, session.Path(), name)

	exited := make(chan struct{})
	go func() {
		_ = vm.WaitCtx(ctx)
		close(exited)
	}()
	select {
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-server.Done():
		return server.Wait()
	case <-stop:
		fmt.Printf("sibling interactive: %s stopping\n", name)
	case <-exited:
		fmt.Printf("sibling interactive: %s exited\n", name)
	}
	return nil
}

// siblingShell runs the ordinary login-shell protocol for one owned connection.
func siblingShell(ctx context.Context, vm *uvm.UtilityVM, name string, conn net.Conn) {
	siblingShellSession(ctx, vm, name, conn, false)
}

// The server retains VM ownership until the shared session has joined all work.
// Protected host control remains independent of guest terminal cancellation.
func siblingShellSession(ctx context.Context, vm *uvm.UtilityVM, name string, conn net.Conn, protected bool, seal ...sibling.PartitionSealCallback) {
	var control sibling.PartitionSealCallback
	if protected && len(seal) == 1 {
		control = seal[0]
	}
	if err := sibling.ServeShellSession(ctx, vm, conn, sibling.ShellSessionOptions{
		Name: name, Directory: "/run/dtb-exec", ToolsDirectory: "/run/dtb-exec", Seal: control,
	}); err != nil {
		log.G(ctx).WithError(err).Debug("sibling shell session ended")
	}
}

// newProtectedSiblingShellServer exclusively acquires the session stop and
// role pipe names, then starts cancellable accept/connection ownership for the
// two already-started workers. Failure closes acquisitions before returning no
// server. Success borrows both VMs until close joins all handlers; caller must
// invoke CloseAndWait even after Wait returns. pairStop must synchronously complete the
// pair's forward-cancellation transition without joining this server. Accept
// failures/stop notify it immediately, so pause cannot strand a private canceled
// server while the pair keeps waiting. No guest work/readiness is implied.
// The optional seal callback is bound before acceptance and owns runtime-control
// readiness and native lifetime independently of the shell server context.
func newProtectedSiblingShellServer(parent context.Context, session *sibling.ControlSession, workers []*protectedSiblingVM, pairStop func(error), seal ...func(string, uint64) (string, error)) (*sibling.ShellServer, error) {
	if len(workers) != 2 || workers[0].vm == nil || workers[1].vm == nil ||
		workers[0].role != diodeRole || workers[1].role != workloadRole || pairStop == nil {
		return nil, errors.New("protected shell server requires the owned diode/workload pair")
	}
	var control func(string, uint64) (string, error)
	if len(seal) == 1 {
		control = seal[0]
	}
	var endpoints []sibling.ShellEndpoint
	for _, worker := range workers {
		endpoints = append(endpoints, sibling.ShellEndpoint{
			Name: siblingRoleName(worker.role),
			Serve: func(ctx context.Context, conn net.Conn) {
				siblingShellSession(ctx, worker.vm, siblingRoleName(worker.role), conn, true,
					func(mask uint64) (string, error) {
						if control == nil {
							return worker.vm.ID(), &uvm.PartitionSealError{Err: errors.New("protected owner is not ready")}
						}
						return control(siblingRoleName(worker.role), mask)
					})
			},
		})
	}
	server, err := sibling.NewShellServer(parent, session, endpoints, pairStop)
	if err != nil {
		return nil, err
	}
	fmt.Println("protected sibling interactive: attach diode|workload or stop")
	return server, nil
}

func sizeFrame(sz console.WinSize) []byte {
	var b [4]byte
	binary.LittleEndian.PutUint16(b[:], sz.Width)
	binary.LittleEndian.PutUint16(b[2:], sz.Height)
	return b[:]
}

var siblingAttachCommand = cli.Command{
	Name:      "attach",
	Usage:     "Open a shell in a running interactive sibling UVM",
	ArgsUsage: "workload|diode",
	Flags:     []cli.Flag{siblingSessionFlag},
	Action: func(c *cli.Context) error {
		name := c.Args().First()
		if c.NArg() != 1 || (name != "workload" && name != "diode") {
			return errors.New("usage: attach workload|diode")
		}
		session, err := loadSiblingSession(c)
		if err != nil {
			return err
		}
		path, err := session.Pipe(name)
		if err != nil {
			return err
		}
		timeout := 5 * time.Second
		conn, err := winio.DialPipe(path, &timeout)
		if err != nil {
			return fmt.Errorf("connect to %s (is the pair running?): %w", name, err)
		}
		defer conn.Close()
		con := console.Current()
		sz, err := con.Size()
		if err != nil {
			return fmt.Errorf("console size: %w", err)
		}
		if err := sibling.WriteTerminalFrame(conn, frameResize, sizeFrame(sz)); err != nil {
			return err
		}
		if err := con.SetRaw(); err != nil {
			return err
		}
		defer func() { _ = con.Reset() }()

		var mu sync.Mutex
		send := func(typ byte, p []byte) error {
			mu.Lock()
			defer mu.Unlock()
			return sibling.WriteTerminalFrame(conn, typ, p)
		}
		go func() {
			buf := make([]byte, 4096)
			for {
				n, err := con.Read(buf)
				if n > 0 && send(frameInput, buf[:n]) != nil {
					return
				}
				if err != nil {
					return
				}
			}
		}()
		// Windows has no SIGWINCH, so poll the console size.
		go func() {
			last := sz
			for range time.Tick(500 * time.Millisecond) {
				cur, err := con.Size()
				if err == nil && cur != last {
					last = cur
					if send(frameResize, sizeFrame(cur)) != nil {
						return
					}
				}
			}
		}()
		_, _ = io.Copy(os.Stdout, conn)
		return nil
	},
}

var siblingStopCommand = cli.Command{
	Name:  "stop",
	Usage: "Stop a running interactive sibling pair",
	Flags: []cli.Flag{siblingSessionFlag},
	Action: func(c *cli.Context) error {
		if c.NArg() != 0 {
			return errors.New("usage: stop --session <file>")
		}
		session, err := loadSiblingSession(c)
		if err != nil {
			return err
		}
		path, err := session.Pipe("stop")
		if err != nil {
			return err
		}
		timeout := 5 * time.Second
		conn, err := winio.DialPipe(path, &timeout)
		if err != nil {
			return fmt.Errorf("connect to selected session (is its owner running?): %w", err)
		}
		return conn.Close()
	},
}
