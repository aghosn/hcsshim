//go:build windows

package guestboot

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"time"
)

var ErrDiagnosticArguments = errors.New("invalid boot diagnostic arguments")

// RunBootDiagnostic runs a one-shot console proof, separate from persistent guest configuration.
func RunBootDiagnostic(args []string, stdout, stderr io.Writer) error {
	return runBootDiagnostic(args, stdout, stderr, boot)
}

func runBootDiagnostic(args []string, stdout, stderr io.Writer,
	runBoot func(string, string, string, time.Duration, siblingOptions, bootOptions) (string, error),
) error {
	flags := flag.NewFlagSet("diagnostic boot", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), "usage: uvmboot diagnostic boot -vmgs FILE -sha256 HASH [options]")
		flags.PrintDefaults()
	}
	source := flags.String("vmgs", "", "Packaged direct-SNP VMGS template")
	expected := flags.String("sha256", "", "Expected template SHA256")
	output := flags.String("output", "results", "Local Windows results directory")
	timeout := flags.Duration("timeout", 90*time.Second, "Boot and console timeout")
	group := flags.String("sibling-group", "", "Existing mixed-pair sibling group GUID")
	section := flags.String("sibling-section", "", "Existing shared section HCS object name")
	length := flags.Int("sibling-length", 0, "Existing shared section length in bytes")
	cpus := flags.Int("cpus", 1, "VP count (must match the IGVM; multi-VP requires explicit readiness markers)")
	memory := flags.Int("memory", 34, "HCS memory in MiB, including the relocated VMSA granule")
	manifest := flags.String("manifest", "", "IGVM launch manifest; infer resources and reject conflicting -cpus/-memory")
	var markers markerFlags
	flags.Var(&markers, "marker", "Required literal console marker; repeat for each VP and the ready barrier (SNP evidence is always required)")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return fmt.Errorf("%w: %w", ErrDiagnosticArguments, err)
	}
	if flags.NArg() != 0 || *source == "" || *expected == "" || *timeout < 15*time.Second || *timeout > 180*time.Second {
		flags.Usage()
		return fmt.Errorf("%w: require -vmgs FILE, -sha256 HASH and a timeout from 15s to 180s; no positional arguments", ErrDiagnosticArguments)
	}
	if *manifest != "" {
		manifestCPUs, manifestMemory, err := manifestResources(*manifest)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrDiagnosticArguments, err)
		}
		conflict := false
		flags.Visit(func(f *flag.Flag) {
			if f.Name == "cpus" && *cpus != manifestCPUs || f.Name == "memory" && *memory != manifestMemory {
				conflict = true
			}
		})
		if conflict {
			return fmt.Errorf("%w: -cpus/-memory conflicts with the IGVM launch manifest", ErrDiagnosticArguments)
		}
		*cpus, *memory = manifestCPUs, manifestMemory
	}
	options := bootOptions{CPUs: *cpus, MemoryMB: *memory, Markers: markers}
	sibling := siblingOptions{Group: *group, Section: *section, Length: *length}
	if err := options.validate(sibling); err != nil {
		return fmt.Errorf("%w: %w", ErrDiagnosticArguments, err)
	}
	if err := sibling.validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrDiagnosticArguments, err)
	}
	run, err := runBoot(*source, *expected, *output, *timeout, sibling, options)
	_, writeErr := fmt.Fprintln(stdout, "Results:", run)
	if err := errors.Join(err, writeErr); err != nil {
		return err
	}
	var message string
	if *group != "" {
		message = "PASS: direct SNP sibling provider echoed 16 packets, received doorbells and cleaned up"
	} else if len(markers) != 0 {
		message = "PASS: direct SNP boot, required readiness markers and cleanup"
	} else {
		message = "PASS: direct SNP boot and root VMBus discovery (sibling link not tested)"
	}
	_, err = fmt.Fprintln(stdout, message)
	return err
}
