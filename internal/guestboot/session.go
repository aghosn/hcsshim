//go:build windows

package guestboot

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/Microsoft/go-winio"
	"github.com/Microsoft/go-winio/pkg/guid"
	"github.com/Microsoft/hcsshim/internal/hcs"
	"github.com/Microsoft/hcsshim/internal/hcs/schema1"
	"github.com/Microsoft/hcsshim/internal/security"
	"github.com/Microsoft/hcsshim/internal/winapi"
	"golang.org/x/sys/windows"
)

// Session describes an owned VM, not guest application readiness.
type Session struct {
	Version        int    `json:"version"`
	SystemID       string `json:"system_id"`
	Phase          string `json:"phase"`
	Plan           *Plan  `json:"plan"`
	Directory      string `json:"directory"`
	Console        string `json:"console_log"`
	SourceSHA256   string `json:"source_sha256,omitempty"`
	DigestVerified bool   `json:"expected_sha256_verified"`
	Error          string `json:"error,omitempty"`
}

func sessionPath(root string) string { return filepath.Join(root, "guest-session.json") }
func controlPipe(id string) string   { return `\\.\pipe\aegis-guest-` + id }

func readSession(root string) (*Session, error) {
	lock, err := lockStateFile(root, false)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	data, err := os.ReadFile(sessionPath(root))
	if err != nil {
		return nil, err
	}
	var state Session
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, err
	}
	if _, err := guid.FromString(state.SystemID); err != nil || state.Version != 1 || state.Plan == nil {
		return nil, errors.New("invalid saved guest session")
	}
	return &state, nil
}

func writeSession(root string, state *Session) error {
	lock, err := lockStateFile(root, true)
	if err != nil {
		return err
	}
	defer lock.Close()
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	path := sessionPath(root)
	if err := os.WriteFile(path+".tmp", data, 0600); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

// Windows replacement can fail while another handle reads the destination.
// A separate byte-range lock serializes publication with readers across processes.
func lockStateFile(root string, exclusive bool) (*os.File, error) {
	file, err := os.OpenFile(filepath.Join(root, "guest-state.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	var flags uint32
	if exclusive {
		flags = windows.LOCKFILE_EXCLUSIVE_LOCK
	}
	if err := windows.LockFileEx(windows.Handle(file.Fd()), flags, 0, 1, 0, &windows.Overlapped{}); err != nil {
		file.Close()
		return nil, fmt.Errorf("lock guest state: %w", err)
	}
	return file, nil
}

func lockSession(root, name string) (*os.File, error) {
	path, err := windows.UTF16PtrFromString(filepath.Join(root, name))
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(path, windows.GENERIC_READ|windows.GENERIC_WRITE, 0,
		nil, windows.OPEN_ALWAYS, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, fmt.Errorf("guest session is busy: %w", err)
	}
	return os.NewFile(uintptr(handle), name), nil
}

func guestAbsent(ctx context.Context, id string) (bool, error) {
	systems, err := hcs.GetComputeSystems(ctx, schema1.ComputeSystemQuery{IDs: []string{id}})
	return len(systems) == 0, err
}

// Start launches a detached instance of the same runner to own HCS and console handles.
// It returns after HCS Start, without interpreting the guest's output.
func Start(plan *Plan) (session *Session, err error) {
	if !winapi.IsElevated() {
		return nil, errors.New("run from elevated PowerShell")
	}
	root, err := localOutput(plan.StateDirectory)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(root, 0700); err != nil {
		return nil, err
	}
	launch, err := lockSession(root, "guest-launch.lock")
	if err != nil {
		return nil, err
	}
	defer launch.Close()
	worker, err := lockSession(root, "guest.lock")
	if err != nil {
		return nil, errors.New("a guest runner owns this session; stop it before starting another")
	}
	defer worker.Close()
	previous, err := readSession(root)
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		absent, err := guestAbsent(ctx, previous.SystemID)
		if err != nil {
			return nil, err
		}
		if !absent {
			return nil, errors.New("the saved guest still exists; stop it before starting another")
		}
		if previous.Phase != "stopped" {
			return nil, errors.New("the previous guest did not stop cleanly; use stop to finish cleanup before starting another")
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	id, err := guid.NewV4()
	if err != nil {
		return nil, err
	}
	state := &Session{Version: 1, SystemID: id.String(), Phase: "starting", Plan: plan,
		Directory: filepath.Join(root, "guest-"+id.String())}
	state.Console = filepath.Join(state.Directory, "console.log")
	if err := os.Mkdir(state.Directory, 0700); err != nil {
		return nil, err
	}
	if err := writeSession(root, state); err != nil {
		return nil, err
	}
	executable, err := os.Executable()
	if err != nil {
		return nil, err
	}
	log, err := os.OpenFile(filepath.Join(state.Directory, "runner.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	defer log.Close()
	command := exec.Command(executable, "guest", "serve", "--state", root, "--id", state.SystemID)
	command.Stdout, command.Stderr = log, log
	command.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.DETACHED_PROCESS | windows.CREATE_NEW_PROCESS_GROUP, HideWindow: true,
	}
	// The child takes the lifetime lock; the launch lock still excludes other starts.
	worker.Close()
	if err := command.Start(); err != nil {
		state.Phase, state.Error = "failed", err.Error()
		return nil, errors.Join(err, writeSession(root, state))
	}
	exited := make(chan struct{})
	var exitErr error
	go func() {
		exitErr = command.Wait()
		close(exited)
	}()
	running := false
	defer func() {
		if running {
			return
		}
		killErr := command.Process.Kill()
		if errors.Is(killErr, os.ErrProcessDone) {
			killErr = nil
		}
		<-exited
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cleanupErr := cleanSystem(cleanupCtx, nil, func(ctx context.Context) (bool, error) {
			return guestAbsent(ctx, state.SystemID)
		})
		if cleanupErr == nil {
			if removeErr := os.Remove(filepath.Join(state.Directory, "guest.vmgs")); removeErr != nil && !os.IsNotExist(removeErr) {
				cleanupErr = removeErr
			}
		}
		err = errors.Join(err, killErr, cleanupErr)
		state.Phase, state.Error = "failed", err.Error()
		err = errors.Join(err, writeSession(root, state))
	}()
	timer := time.NewTimer(90 * time.Second)
	defer timer.Stop()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			current, err := readSession(root)
			if err != nil {
				return nil, err
			}
			if current.Phase == "running" {
				current, err = Status(root)
				if err != nil {
					return nil, fmt.Errorf("guest runner startup handshake: %w", err)
				}
				if current.Phase != "running" {
					return current, fmt.Errorf("guest runner stopped during startup: %s", current.Error)
				}
				running = true
				return current, nil
			}
		case <-exited:
			current, readErr := readSession(root)
			if readErr != nil {
				return nil, errors.Join(exitErr, readErr)
			}
			return current, errors.Join(exitErr, fmt.Errorf("guest runner exited: phase=%s error=%s; see %s",
				current.Phase, current.Error, filepath.Join(state.Directory, "runner.log")))
		case <-timer.C:
			return state, errors.New("HCS startup timed out; terminating the owned guest runner")
		}
	}
}

func control(root, action string) (*Session, error) {
	state, err := readSession(root)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	connection, err := winio.DialPipeContext(ctx, controlPipe(state.SystemID))
	if err != nil {
		worker, lockErr := lockSession(root, "guest.lock")
		if lockErr != nil {
			return nil, fmt.Errorf("owned guest runner is not responding: %w", err)
		}
		defer worker.Close()
		absent, queryErr := guestAbsent(ctx, state.SystemID)
		if queryErr != nil {
			return nil, queryErr
		}
		if !absent {
			return nil, fmt.Errorf("saved VM still exists without its control endpoint: %w", err)
		}
		if state.Phase == "stopped" {
			return state, nil
		}
		if action == "stop" {
			// Recover a crashed owner only after confirming that its VM is absent.
			if removeErr := os.Remove(filepath.Join(state.Directory, "guest.vmgs")); removeErr != nil && !os.IsNotExist(removeErr) {
				return nil, removeErr
			}
			state.Phase = "stopped"
			return state, writeSession(root, state)
		}
		state.Phase = "failed"
		state.Error = "guest runner exited; VM is absent; use stop to finish cleanup"
		return state, nil
	}
	defer connection.Close()
	if err := connection.SetDeadline(time.Now().Add(45 * time.Second)); err != nil {
		return nil, err
	}
	if err := json.NewEncoder(connection).Encode(action); err != nil {
		return nil, err
	}
	if err := json.NewDecoder(connection).Decode(state); err != nil {
		return nil, err
	}
	if action == "stop" && state.Phase != "stopped" {
		return state, fmt.Errorf("guest cleanup failed: %s", state.Error)
	}
	return state, nil
}

func Status(root string) (*Session, error) { return control(root, "status") }
func Stop(root string) (*Session, error) {
	launch, err := lockSession(root, "guest-launch.lock")
	if err != nil {
		return nil, err
	}
	defer launch.Close()
	state, err := control(root, "stop")
	if err != nil {
		return state, err
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		worker, err := lockSession(root, "guest.lock")
		if err == nil {
			worker.Close()
			return state, nil
		}
		if time.Now().After(deadline) {
			return state, fmt.Errorf("guest stopped but its runner has not released the session: %w", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// Serve holds all VM handles until stop, guest exit, or an infrastructure failure.
func Serve(root, id string) (err error) {
	if !winapi.IsElevated() {
		return errors.New("run from elevated PowerShell")
	}
	worker, err := lockSession(root, "guest.lock")
	if err != nil {
		return err
	}
	defer worker.Close()
	state, err := readSession(root)
	if err != nil {
		return err
	}
	if state.SystemID != id || state.Phase != "starting" {
		return errors.New("guest launch identity does not match the saved session")
	}
	return serveSession(root, state)
}

func serveSession(root string, state *Session) (err error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var system *hcs.System
	attempted := false
	vmgs := filepath.Join(state.Directory, "guest.vmgs")
	cleanupDone := false
	var cleanupErr error
	cleanup := func() error {
		if cleanupDone {
			return cleanupErr
		}
		cleanupDone = true
		cleanupCtx, stop := context.WithTimeout(context.Background(), 30*time.Second)
		defer stop()
		if attempted {
			var owned bootSystem
			if system != nil {
				owned = system
			}
			cleanupErr = cleanSystem(cleanupCtx, owned, func(ctx context.Context) (bool, error) {
				return guestAbsent(ctx, state.SystemID)
			})
		}
		if cleanupErr == nil {
			if removeErr := os.Remove(vmgs); removeErr != nil && !os.IsNotExist(removeErr) {
				cleanupErr = removeErr
			}
		}
		return cleanupErr
	}
	defer func() {
		if !cleanupDone {
			err = errors.Join(err, cleanup())
		}
		if err != nil {
			state.Phase, state.Error = "failed", err.Error()
		} else {
			state.Phase = "stopped"
		}
		err = errors.Join(err, writeSession(root, state))
	}()
	startCtx, startCancel := context.WithTimeout(ctx, 90*time.Second)
	defer startCancel()
	absent, err := guestAbsent(startCtx, state.SystemID)
	if err != nil || !absent {
		return errors.Join(err, errors.New("cannot establish exclusive ownership of generated HCS ID"))
	}
	state.SourceSHA256, err = copyState(state.Plan.VMGS, vmgs, state.Plan.ExpectedSHA256)
	if err != nil {
		return err
	}
	state.DigestVerified = state.Plan.ExpectedSHA256 != ""
	if err := security.GrantVmGroupAccessWithMask(vmgs, security.AccessMaskAll); err != nil {
		return err
	}
	listener, err := winio.ListenPipe(controlPipe(state.SystemID), &winio.PipeConfig{
		SecurityDescriptor: "D:P(A;;GA;;;SY)(A;;GA;;;BA)",
	})
	if err != nil {
		return err
	}
	defer listener.Close()
	consolePipe := `\\.\pipe\aegis-console-` + state.SystemID
	console, err := winio.ListenPipe(consolePipe, &winio.PipeConfig{
		SecurityDescriptor: "D:P(A;;GA;;;SY)(A;;GA;;;BA)",
	})
	if err != nil {
		return err
	}
	defer console.Close()
	log, err := os.OpenFile(state.Console, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer log.Close()
	consoleDone := make(chan error, 1)
	var consoleMu sync.Mutex
	var consoleConnection net.Conn
	go func() {
		connection, acceptErr := console.Accept()
		if acceptErr != nil {
			consoleDone <- acceptErr
			return
		}
		consoleMu.Lock()
		consoleConnection = connection
		if ctx.Err() != nil {
			connection.Close()
		}
		consoleMu.Unlock()
		_, copyErr := io.Copy(log, connection)
		connection.Close()
		consoleDone <- copyErr
	}()
	consoleJoined := false
	defer func() {
		cancel()
		console.Close()
		consoleMu.Lock()
		if consoleConnection != nil {
			consoleConnection.Close()
		}
		consoleMu.Unlock()
		if !consoleJoined {
			<-consoleDone
		}
	}()
	configuration := snpConfiguration(state.SystemID, vmgs, consolePipe,
		bootOptions{CPUs: state.Plan.ProcessorCount, MemoryMB: state.Plan.MemoryMB})
	configuration["Owner"] = "aegis-guest-" + state.SystemID
	data, err := json.MarshalIndent(configuration, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(state.Directory, "hcs-config.json"), data, 0600); err != nil {
		return err
	}
	attempted = true
	system, err = hcs.CreateComputeSystem(startCtx, state.SystemID, configuration)
	if err != nil {
		return err
	}
	if err := system.Start(startCtx); err != nil {
		return err
	}
	state.Phase = "running"
	if err := writeSession(root, state); err != nil {
		return err
	}
	exited := make(chan error, 1)
	go func() { exited <- system.WaitCtx(ctx) }()
	return serveControl(ctx, listener, state, exited, consoleDone, &consoleJoined,
		func() error { return writeSession(root, state) }, cleanup)
}

func serveControl(ctx context.Context, listener net.Listener, state *Session, exited, consoleDone <-chan error,
	consoleJoined *bool, persist, cleanup func() error) error {
	type request struct {
		connection net.Conn
		action     string
	}
	requests := make(chan request)
	acceptErrors := make(chan error, 1)
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				acceptErrors <- err
				return
			}
			if err := connection.SetDeadline(time.Now().Add(45 * time.Second)); err != nil {
				fmt.Fprintln(os.Stderr, "guest control deadline:", err)
				connection.Close()
				continue
			}
			var action string
			if err := json.NewDecoder(io.LimitReader(connection, 1024)).Decode(&action); err != nil {
				fmt.Fprintln(os.Stderr, "guest control request:", err)
				connection.Close()
				continue
			}
			select {
			case requests <- request{connection, action}:
			case <-ctx.Done():
				connection.Close()
				return
			}
		}
	}()
	for {
		select {
		case request := <-requests:
			if request.action == "stop" {
				err := cleanup()
				if err != nil {
					state.Phase, state.Error = "failed", err.Error()
				} else {
					state.Phase = "stopped"
				}
				err = errors.Join(err, persist())
				if err != nil {
					state.Phase, state.Error = "failed", err.Error()
				}
				encodeErr := json.NewEncoder(request.connection).Encode(state)
				request.connection.Close()
				return errors.Join(err, encodeErr)
			}
			if request.action != "status" {
				fmt.Fprintln(os.Stderr, "unknown guest control action:", request.action)
				request.connection.Close()
				continue
			}
			encodeErr := json.NewEncoder(request.connection).Encode(state)
			request.connection.Close()
			if encodeErr != nil {
				fmt.Fprintln(os.Stderr, "guest control response:", encodeErr)
			}
		case err := <-exited:
			return errors.Join(errors.New("guest exited without an explicit stop"), err)
		case err := <-consoleDone:
			*consoleJoined = true
			if err != nil {
				return fmt.Errorf("console capture failed: %w", err)
			}
			// Closing COM1 is not a request to stop the VM.
			consoleDone = nil
		case err := <-acceptErrors:
			return fmt.Errorf("guest control listener failed: %w", err)
		}
	}
}
