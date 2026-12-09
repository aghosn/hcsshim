//go:build windows

package sibling

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/Microsoft/hcsshim/internal/cow"
	"github.com/opencontainers/runtime-spec/specs-go"
)

const (
	TerminalInputFrame  byte = 0
	TerminalResizeFrame byte = 1
)

func ReadTerminalFrame(reader io.Reader) (byte, []byte, error) {
	var header [3]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return 0, nil, err
	}
	payload := make([]byte, binary.LittleEndian.Uint16(header[1:]))
	_, err := io.ReadFull(reader, payload)
	return header[0], payload, err
}

func WriteTerminalFrame(writer io.Writer, kind byte, payload []byte) error {
	if len(payload) > 1<<16-1 {
		return errors.New("terminal frame payload exceeds uint16 length")
	}
	frame := make([]byte, 3+len(payload))
	frame[0] = kind
	binary.LittleEndian.PutUint16(frame[1:], uint16(len(payload)))
	copy(frame[3:], payload)
	n, err := writer.Write(frame)
	if err == nil && n != len(frame) {
		return io.ErrShortWrite
	}
	return err
}

// ReadShellStart handles host control before any guest process is created.
// A nil size with no error means the host control request was already served.
// The VM owner alone decides whether to supply a protected seal callback.
func ReadShellStart(conn net.Conn, name string, seal PartitionSealCallback) (*specs.Box, error) {
	kind, payload, err := ReadTerminalFrame(conn)
	if err != nil {
		return nil, err
	}
	if kind == PartitionSealFrame {
		return nil, ServePartitionSeal(conn, name, kind, payload, seal)
	}
	if kind != TerminalResizeFrame || len(payload) != 4 {
		err := errors.New("expected an initial terminal resize frame; use run.ps1 container for containerd-managed containers")
		_, writeErr := fmt.Fprintf(conn, "sibling interactive: %v.\r\n", err)
		return nil, errors.Join(err, writeErr)
	}
	return &specs.Box{
		Width:  uint(binary.LittleEndian.Uint16(payload)),
		Height: uint(binary.LittleEndian.Uint16(payload[2:])),
	}, nil
}

func relayShellInput(reader io.Reader, input io.Writer, resize func(uint16, uint16)) error {
	for {
		kind, payload, err := ReadTerminalFrame(reader)
		if err != nil {
			return err
		}
		switch kind {
		case TerminalInputFrame:
			n, err := input.Write(payload)
			if err != nil {
				return err
			}
			if n != len(payload) {
				return io.ErrShortWrite
			}
		case TerminalResizeFrame:
			if len(payload) == 4 {
				resize(binary.LittleEndian.Uint16(payload), binary.LittleEndian.Uint16(payload[2:]))
			}
		}
	}
}

type ShellSessionOptions struct {
	Name           string
	Directory      string
	ToolsDirectory string
	Seal           PartitionSealCallback
}

// ServeShellSession retains the process through input-handler completion and
// output drainage. Read cancellation must not close the still-draining output.
// VM teardown remains the caller's responsibility, independent of this session.
func ServeShellSession(parent context.Context, host cow.ProcessHost, conn net.Conn, options ShellSessionOptions) error {
	defer conn.Close()
	size, err := ReadShellStart(conn, options.Name, options.Seal)
	if err != nil || size == nil {
		return err
	}
	if host == nil {
		err := errors.New("this endpoint supports host control only; the diode has no guest shell")
		_, writeErr := fmt.Fprintf(conn, "sibling interactive: %v.\r\n", err)
		return errors.Join(err, writeErr)
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	command := NewJoinedGuestCommand(ctx, host, "sh")
	command.Spec.Terminal = true
	command.Spec.Cwd = options.Directory
	command.Spec.Env = append(command.Spec.Env, "TERM=xterm-256color", "HOME=/root",
		"PS1="+options.Name+":\\w# ",
		"PATH="+options.ToolsDirectory+":/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
	command.Spec.ConsoleSize = size
	input, writer := io.Pipe()
	defer input.Close()
	defer writer.Close()
	// Closing the producer delivers EOF to Cmd instead of a closed-reader error.
	command.Stdin = struct {
		io.Reader
		io.Closer
	}{input, writer}
	command.Stdout = conn
	if err := command.Start(); err != nil {
		_, writeErr := fmt.Fprintf(conn, "sibling interactive: start shell: %v\r\n", err)
		return errors.Join(err, writeErr)
	}
	exited := make(chan struct{})
	inputDone := make(chan error, 1)
	go func() {
		defer writer.Close()
		err := relayShellInput(conn, writer, func(width, height uint16) {
			select {
			case <-exited:
				return
			case <-ctx.Done():
				return
			default:
			}
			if err := command.Process.ResizeConsole(ctx, width, height); err != nil {
				command.Log.WithError(err).Debug("sibling terminal resize failed")
			}
		})
		select {
		case <-exited:
		default:
			cancel()
		}
		inputDone <- err
	}()
	waitErr := command.Process.Wait()
	close(exited)
	_ = writer.Close()
	readErr := shellCloseError(conn.SetReadDeadline(time.Now()))
	writeErr := shellCloseError(conn.SetWriteDeadline(time.Now().Add(command.CopyAfterExitTimeout)))
	if readErr != nil || writeErr != nil {
		_ = conn.Close()
	}
	inputErr := <-inputDone
	if errors.Is(inputErr, io.EOF) || errors.Is(inputErr, io.ErrClosedPipe) ||
		errors.Is(inputErr, net.ErrClosed) || errors.Is(inputErr, os.ErrDeadlineExceeded) {
		inputErr = nil
	}
	commandErr := command.Wait()
	if errors.Is(commandErr, waitErr) {
		waitErr = nil
	}
	return errors.Join(waitErr, readErr, writeErr, inputErr, commandErr)
}
