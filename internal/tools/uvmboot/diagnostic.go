//go:build windows

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/Microsoft/hcsshim/internal/ahvreport"
	"github.com/Microsoft/hcsshim/internal/guestboot"
	"github.com/Microsoft/hcsshim/internal/sealtesthost"
	"github.com/urfave/cli"
)

var diagnosticCommand = cli.Command{
	Name:  "diagnostic",
	Usage: "Run explicit proofs without changing normal guest configuration",
	Subcommands: []cli.Command{
		diagnosticAction("boot", "Boot a direct-SNP guest, assert console evidence and clean up",
			guestboot.RunBootDiagnostic, guestboot.ErrDiagnosticArguments),
		diagnosticAction("sealtest", "Run host seal diagnostics against an explicitly verified disposable workload",
			sealtesthost.Run, sealtesthost.ErrArguments),
		diagnosticAction("verify-report", "Verify an AHVF v4 signed prefix from stdin using its embedded CPA key",
			func(args []string, _ io.Writer, stderr io.Writer) error {
				return runReportDiagnostic(args, os.Stdin, stderr)
			}, errReportArguments),
	},
}

var errReportArguments = errors.New("invalid report diagnostic arguments")

func runReportDiagnostic(args []string, input io.Reader, stderr io.Writer) error {
	flags := flag.NewFlagSet("diagnostic verify-report", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), "usage: uvmboot diagnostic verify-report < signed-prefix.bin")
		fmt.Fprintln(flags.Output(), "Verifies one bounded AHVF v4 signed prefix without attachments; no output on success.")
		fmt.Fprintln(flags.Output(), "The embedded CPA signing key is not authenticated.")
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return fmt.Errorf("%w: %w", errReportArguments, err)
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("%w: expected binary AHVF signed prefix on stdin, not positional arguments", errReportArguments)
	}
	return ahvreport.VerifySignedPrefix(input)
}

func diagnosticAction(name, usage string, run func([]string, io.Writer, io.Writer) error, argumentError error) cli.Command {
	return cli.Command{
		Name:            name,
		Usage:           usage + "; use --help for options",
		SkipFlagParsing: true,
		Action: func(c *cli.Context) error {
			root := c
			for root.Parent() != nil {
				root = root.Parent()
			}
			for _, flag := range root.GlobalFlagNames() {
				if c.GlobalIsSet(flag) && flag != "debug" {
					return fmt.Errorf("%s diagnostics use command-local options, not global --%s", name, flag)
				}
			}
			err := run(c.Args(), c.App.Writer, c.App.ErrWriter)
			if errors.Is(err, argumentError) {
				return cli.NewExitError(err.Error(), 2)
			}
			return err
		},
	}
}
