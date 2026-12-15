//go:build windows

package sibling

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/Microsoft/hcsshim/internal/cmd"
	"github.com/Microsoft/hcsshim/internal/cow"
	"github.com/Microsoft/hcsshim/internal/log"
	"github.com/Microsoft/hcsshim/internal/uvm"
)

const exportParameters = "/sys/module/diode_storvsp/parameters/"

func storageProviderCommand(directIO bool) string {
	command := `insmod /run/sibling/diode_storvsp.ko/diode_storvsp.ko "backends=$storage_dev" luns=0 read_only=true`
	if directIO {
		command += ` direct_io=1; test "$(cat ` + exportParameters + `direct_io)" = Y`
	}
	return command
}

type commandRunner func(context.Context, string) (string, error)

// ExportControl is the live diode_storvsp control plane. No failure, including a
// canceled GCS request, is evidence that an export has been withdrawn.
type ExportControl struct {
	run  commandRunner
	gate chan struct{}
}

func NewExportControl(diode *uvm.UtilityVM) (*ExportControl, error) {
	if diode == nil || diode.OS() != "linux" {
		return nil, errors.New("sibling exports require a Linux diode")
	}
	return newExportControl(func(ctx context.Context, script string) (string, error) {
		return runGuest(ctx, diode, script)
	}), nil
}

func newExportControl(run commandRunner) *ExportControl {
	return &ExportControl{run: run, gate: make(chan struct{}, 1)}
}

// cmd.Cmd uses context.TODO for CreateProcess. Preserve its cancellation/stdio
// handling while binding the GCS create request itself to the operation context.
type contextHost struct {
	cow.ProcessHost
	ctx context.Context
}

func (h contextHost) CreateProcess(_ context.Context, settings interface{}) (cow.Process, error) {
	return h.ProcessHost.CreateProcess(h.ctx, settings)
}

func runGuest(ctx context.Context, vm *uvm.UtilityVM, script string) (string, error) {
	var out, stderr bytes.Buffer
	command := cmd.CommandContext(ctx, contextHost{vm, ctx}, "/bin/sh", "-ec", script)
	command.CopyAfterExitTimeout = time.Second
	command.Stdout, command.Stderr = &out, &stderr
	err := command.Run()
	if err != nil {
		return out.String(), fmt.Errorf("guest command: %w; stdout:\n%s\nstderr:\n%s",
			err, guestOutputTail(out.String()), guestOutputTail(stderr.String()))
	}
	return out.String(), nil
}

// joinedGuestCommand binds creation and all command-owned callbacks to ctx.
// The caller retains vm and output until Run/Wait returns, even past deadlines.
func joinedGuestCommand(ctx context.Context, vm *uvm.UtilityVM, script string, output io.Writer) *cmd.Cmd {
	command := NewJoinedGuestCommand(ctx, vm, "/bin/sh", "-ec", script)
	command.Stdout, command.Stderr = output, output
	return command
}

// NewJoinedGuestCommand retains the process through command-owned callbacks.
// The caller retains host and joins any external input producer.
func NewJoinedGuestCommand(ctx context.Context, host cow.ProcessHost, name string, args ...string) *cmd.Cmd {
	command := cmd.CommandContext(ctx, contextHost{host, ctx}, name, args...)
	command.JoinBackgroundOperations = true
	command.CopyAfterExitTimeout = 5 * time.Second
	return command
}

// EvidenceListener owns a foreground guest reporter. The owner registers it
// before Start, cancels and attempts a join before native termination, and
// requires host borrower completion before releasing VM or backing ownership.
// Neither its readiness marker nor successful process creation proves exchange.
type EvidenceListener struct {
	command *cmd.Cmd
	ready   chan struct{}
	done    chan struct{}
	err     error
	exited  bool
	matched int
}

// NewEvidenceListener prepares the owner's fixed role tool without starting it.
func NewEvidenceListener(setup, lifetime context.Context, vm *uvm.UtilityVM, tool string) *EvidenceListener {
	s := &EvidenceListener{ready: make(chan struct{}), done: make(chan struct{})}
	s.command = NewJoinedGuestCommand(setup, vm, tool, "evidence-serve")
	s.command.Context = lifetime
	s.command.Stderr = s
	return s
}

// Write consumes the reporter's private stderr stream, recognizing only the
// fixed readiness line, including lines split across writes. Nothing is logged.
func (s *EvidenceListener) Write(p []byte) (int, error) {
	const marker = "AHV evidence listener ready\n"
	for _, b := range p {
		if s.matched == len(marker) {
			break
		}
		if s.matched >= 0 && b == marker[s.matched] {
			s.matched++
			if s.matched == len(marker) {
				close(s.ready)
			}
		} else if b == '\n' {
			s.matched = 0
		} else {
			s.matched = -1
		}
	}
	return len(p), nil
}

// Start dispatches once; an uncertain create is not proof of process exit.
// onExit reports a lost listener independently of stderr and peer traffic.
func (s *EvidenceListener) Start(lifetime context.Context, onExit func(error)) error {
	if err := context.Cause(lifetime); err != nil {
		s.exited = true // No dispatch.
		close(s.done)
		return err
	}
	if err := s.command.Start(); err != nil {
		s.err = fmt.Errorf("evidence listener creation outcome uncertain: %w", err)
		close(s.done)
		return s.err
	}
	go func() {
		waitErr := s.command.Process.Wait()
		if lifetime.Err() == nil {
			onExit(errors.Join(errors.New("local evidence listener exited unexpectedly"), waitErr))
		}
		s.err = s.command.Wait()
		s.exited = s.command.ExitState.ExitCode() != -1
		close(s.done)
	}()
	return nil
}

// WaitReady observes local listening, without requiring any peer request.
func (s *EvidenceListener) WaitReady(ctx context.Context) error {
	select {
	case <-s.ready:
		return context.Cause(ctx)
	case <-s.done:
		return errors.Join(errors.New("evidence listener ended before readiness"), s.err)
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}

// Join waits for a clean pre-termination join, including observed process exit.
// After native termination use Drain to check host borrowers independently.
func (s *EvidenceListener) Join(ctx context.Context) error {
	select {
	case <-s.done:
		if !s.exited {
			return errors.Join(errors.New("evidence listener exit unobserved"), s.err)
		}
		return nil
	case <-ctx.Done():
		return fmt.Errorf("evidence listener not joined: %w", ctx.Err())
	}
}

// Drain waits for all host command and stream work. A completed borrower can
// still have an error or an unobserved guest exit; native exit is checked separately.
func (s *EvidenceListener) Drain(ctx context.Context) (bool, error) {
	select {
	case <-s.done:
	case <-ctx.Done():
		// Prefer a completed borrower if its publication raced the deadline.
		select {
		case <-s.done:
		default:
			return false, fmt.Errorf("evidence listener borrower did not finish: %w", ctx.Err())
		}
	}
	if !s.exited {
		return true, errors.New("evidence listener exit unobserved")
	}
	return true, s.err
}

// runGuestJoined is the protected setup/export path; ordinary runGuest stays
// unchanged. Capture required control output independently of best-effort logging;
// a log write failure is not a guest-command or protected-ownership failure.
func runGuestJoined(ctx context.Context, vm *uvm.UtilityVM, script string, output io.Writer) (string, error) {
	var out, stderr bytes.Buffer
	command := joinedGuestCommand(ctx, vm, script, output)
	command.Stdout, command.Stderr = &out, &stderr
	err := command.Run()
	if _, logErr := fmt.Fprint(output, out.String(), stderr.String()); logErr != nil {
		log.G(ctx).WithError(logErr).Warn("protected guest output could not be logged")
	}
	if err != nil {
		return out.String(), fmt.Errorf("protected guest %s: %w: %s", vm.ID(), err, strings.TrimSpace(stderr.String()))
	}
	return out.String(), ctx.Err()
}

func guestOutputTail(output string) string {
	const limit = 16384
	if len(output) > limit {
		return "[earlier output truncated]\n" + output[len(output)-limit:]
	}
	return strings.TrimSpace(output)
}

func bootstrapCommand(stage, script string) string {
	diagnostics := `rc=$?; trap - EXIT; if [ "$rc" -ne 0 ]; then set +e; set +x; ` +
		`printf '%s\n' ` + Quote("sibling bootstrap failed: "+stage) + ` >&2; ` +
		`for file in /sys/bus/vmbus/drivers/sibling_bus/*-*/sibling_instance ` +
		`/sys/module/diode_storvsp/parameters/exports /run/gcs-relay.log; do ` +
		`if [ -r "$file" ]; then printf '\n=== %s ===\n' "$file" >&2; tail -n 40 "$file" >&2; fi; done; ` +
		`ls -l /sys/class/net >&2; ` +
		`for p in /sys/class/net/*; do ` +
		`printf '%s device=%s driver=%s\n' "$p" "$(readlink -f "$p/device")" "$(readlink -f "$p/device/driver")" >&2; done; ` +
		`dmesg | tail -n 60 >&2; fi; exit "$rc"`
	return "trap " + Quote(diagnostics) + " EXIT; set -x; " + script
}

func runBootstrapGuest(ctx context.Context, vm *uvm.UtilityVM, stage, script string) (string, error) {
	entry := log.G(ctx).WithField("stage", stage)
	entry.Info("sibling bootstrap starting")
	output, err := runGuest(ctx, vm, bootstrapCommand(stage, script))
	if err != nil {
		entry.WithError(err).Error("sibling bootstrap failed")
		return output, fmt.Errorf("%s: %w", stage, err)
	}
	entry.Info("sibling bootstrap complete")
	return output, nil
}

type export struct {
	token    uint64
	readOnly bool
	retiring bool
}

func parseExports(text string) (map[uint8]export, error) {
	exports := make(map[uint8]export)
	for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 7 {
			return nil, fmt.Errorf("invalid diode export listing line %q", line)
		}
		lun, err := strconv.ParseUint(fields[0], 10, 8)
		if err != nil || lun == 255 {
			return nil, fmt.Errorf("invalid diode export LUN %q", fields[0])
		}
		token, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid diode export token %q", fields[1])
		}
		if (fields[2] != "0" && fields[2] != "1") || (fields[5] != "0" && fields[5] != "1") {
			return nil, fmt.Errorf("invalid diode export flags in %q", line)
		}
		device := strings.Split(fields[3], ":")
		if len(device) != 2 {
			return nil, fmt.Errorf("invalid diode export device %q", fields[3])
		}
		for _, number := range []string{device[0], device[1], fields[4], fields[6]} {
			if _, err := strconv.ParseUint(number, 10, 64); err != nil {
				return nil, fmt.Errorf("invalid diode export number %q", number)
			}
		}
		if _, ok := exports[uint8(lun)]; ok {
			return nil, fmt.Errorf("duplicate diode export LUN %d", lun)
		}
		exports[uint8(lun)] = export{token: token, readOnly: fields[2] == "1", retiring: fields[5] == "1"}
	}
	return exports, nil
}

func (c *ExportControl) listing(ctx context.Context) (map[uint8]export, error) {
	text, err := c.run(ctx, "cat "+exportParameters+"exports")
	if err != nil {
		return nil, fmt.Errorf("cannot establish diode export state: %w", err)
	}
	return parseExports(text)
}

func (c *ExportControl) checkProvider(ctx context.Context) error {
	if _, err := c.run(ctx, "test -w "+exportParameters+"export_add && test -w "+exportParameters+"export_remove"); err != nil {
		return fmt.Errorf("diode provider does not support live exports: %w", err)
	}
	exports, err := c.listing(ctx)
	if err != nil {
		return err
	}
	root, ok := exports[0]
	if !ok || !root.readOnly || root.retiring {
		return errors.New("diode provider has no active read-only root LUN 0")
	}
	return nil
}

func (c *ExportControl) lock(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case c.gate <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func validateExport(lun uint8, token uint64) error {
	if lun == 0 || lun == 255 || token == 0 {
		return errors.New("dynamic sibling exports require LUN 1..254 and a nonzero token; root LUN 0 is reserved")
	}
	return nil
}

func (c *ExportControl) Add(ctx context.Context, controller, lun uint, exportLUN uint8, token uint64, readOnly bool) error {
	if err := validateExport(exportLUN, token); err != nil {
		return err
	}
	resolve, err := RPDeviceCommand(controller, lun)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := c.lock(ctx); err != nil {
		return err
	}
	defer func() { <-c.gate }()
	exports, err := c.listing(ctx)
	if err != nil {
		return err
	}
	if existing, ok := exports[exportLUN]; ok {
		if existing.token == token && existing.readOnly == readOnly && !existing.retiring {
			return nil
		}
		return fmt.Errorf("diode LUN %d is already owned or retiring", exportLUN)
	}
	ro := 0
	if readOnly {
		ro = 1
	}
	_, writeErr := c.run(ctx, resolve+fmt.Sprintf(
		`printf '%%s\n' "%d %d %d $storage_dev" >`+exportParameters+"export_add", exportLUN, ro, token))
	exports, err = c.listing(ctx)
	if err != nil {
		return errors.Join(writeErr, err)
	}
	if existing, ok := exports[exportLUN]; ok && existing.token == token &&
		existing.readOnly == readOnly && !existing.retiring {
		return nil
	}
	return errors.Join(writeErr, fmt.Errorf("diode export LUN %d token %d was not confirmed active", exportLUN, token))
}

func (c *ExportControl) Remove(ctx context.Context, lun uint8, token uint64) error {
	if err := validateExport(lun, token); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := c.lock(ctx); err != nil {
		return err
	}
	defer func() { <-c.gate }()
	exports, err := c.listing(ctx)
	if err != nil {
		return err
	}
	existing, ok := exports[lun]
	if !ok {
		return nil
	}
	if existing.token != token {
		return fmt.Errorf("refusing stale removal of diode LUN %d token %d (current %d)", lun, token, existing.token)
	}
	_, writeErr := c.run(ctx, fmt.Sprintf("printf '%%s\\n' '%d %d' >"+exportParameters+"export_remove", lun, token))
	for {
		exports, err = c.listing(ctx)
		if err != nil {
			return errors.Join(writeErr, err)
		}
		if current, ok := exports[lun]; !ok {
			return nil
		} else if current.token != token {
			return fmt.Errorf("diode LUN %d changed ownership during removal", lun)
		}
		select {
		case <-ctx.Done():
			return errors.Join(writeErr, fmt.Errorf("diode export still present; backing must remain attached: %w", ctx.Err()))
		case <-time.After(100 * time.Millisecond):
		}
	}
}
