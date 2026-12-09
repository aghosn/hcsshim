//go:build windows

package main

import (
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/Microsoft/go-winio/pkg/guid"
	"github.com/sirupsen/logrus"
	"github.com/urfave/cli"

	"github.com/Microsoft/hcsshim/internal/uvm"
	"github.com/Microsoft/hcsshim/internal/winapi"
)

//go:generate pwsh -Command "../../../scripts/New-ResourceObjectFile.ps1 -ErrorAction 'Stop' -Destination '.' -Name 'uvmboot' -UseVersionFile -Architecture 'all'"

const (
	cpusArgName                 = "cpus"
	memoryArgName               = "memory"
	allowOvercommitArgName      = "allow-overcommit"
	enableDeferredCommitArgName = "enable-deferred-commit"
	measureArgName              = "measure"
	parallelArgName             = "parallel"
	countArgName                = "count"
	resourcePartitionArgName    = "resource-partition"

	execCommandLineArgName = "exec"
	uvmConsolePipe         = "\\\\.\\pipe\\uvmpipe"
)

var (
	debug  bool
	useGCS bool
)

type uvmRunFunc func(string) error

func main() {
	app := cli.NewApp()
	app.Name = "uvmboot"
	app.Usage = "Boot a utility VM"

	app.Flags = []cli.Flag{
		cli.Uint64Flag{
			Name:  cpusArgName,
			Usage: "Number of CPUs on the UVM. Uses hcsshim default if not specified",
		},
		cli.UintFlag{
			Name:  memoryArgName,
			Usage: "Amount of memory on the UVM, in MB. Uses hcsshim default if not specified",
		},
		cli.StringFlag{
			Name:  vmCPUsArgName,
			Usage: "Comma-separated CPU counts in uvmboot-N order; exactly --count entries, each 1..256",
		},
		cli.StringFlag{
			Name:  vmMemoryArgName,
			Usage: "Comma-separated memory sizes in MiB in uvmboot-N order; exactly --count positive entries",
		},
		cli.BoolFlag{
			Name:  measureArgName,
			Usage: "Measure wall clock time of the UVM run",
		},
		cli.IntFlag{
			Name:  parallelArgName,
			Value: 1,
			Usage: "Number of UVMs to boot in parallel",
		},
		cli.IntFlag{
			Name:  countArgName,
			Value: 1,
			Usage: "Total number of UVMs to run",
		},
		cli.BoolFlag{
			Name:  allowOvercommitArgName,
			Usage: "Allow memory overcommit on the UVM",
		},
		cli.BoolFlag{
			Name:  enableDeferredCommitArgName,
			Usage: "Enable deferred commit on the UVM",
		},
		cli.BoolFlag{
			Name:        "debug",
			Usage:       "Increase logging verbosity",
			Destination: &debug,
		},
		cli.BoolFlag{
			Name:        "gcs",
			Usage:       "Launch the GCS and perform requested operations via its RPC interface",
			Destination: &useGCS,
		},
		cli.StringFlag{
			Name:  resourcePartitionArgName,
			Usage: "Resource partition GUID to assign UVM to",
		},
	}

	app.Commands = []cli.Command{
		launchConfigCommand("plan"),
		launchConfigCommand("start"),
		guestCommand,
		diagnosticCommand,
		cpuTopologyCommand,
		cpuGroupCommand,
		lcowCommand,
		wcowCommand,
		cwcowCommand,
		siblingAttachCommand,
		siblingSealCommand,
		siblingStopCommand,
		siblingRuntimeConfigCommand,
	}

	app.Before = func(c *cli.Context) error {
		command := c.Args().First()
		if command != "plan" && command != "start" {
			if err := prepareVMResources(c); err != nil {
				return err
			}
		}
		if !winapi.IsElevated() && command != "guest" && command != "diagnostic" && command != "plan" && command != "start" {
			return fmt.Errorf("%s must be run in an elevated context", c.App.Name)
		}

		lvl := logrus.WarnLevel
		if debug {
			// as a debugging tool, opt for more logs over less
			lvl = logrus.TraceLevel
		}
		logrus.SetLevel(lvl)

		return nil
	}

	if err := app.Run(os.Args); err != nil {
		logrus.Fatalf("%v\n", err)
	}
}

func setGlobalOptions(c *cli.Context, options *uvm.Options) error {
	// TODO: create appropriate spec for (conf) WCOW and handle annotations here
	if err := setVMResources(c, options); err != nil {
		return err
	}
	if c.GlobalIsSet(allowOvercommitArgName) {
		options.AllowOvercommit = c.GlobalBool(allowOvercommitArgName)
	}
	if c.GlobalIsSet(enableDeferredCommitArgName) {
		options.EnableDeferredCommit = c.GlobalBool(enableDeferredCommitArgName)
	}
	if c.GlobalIsSet(enableDeferredCommitArgName) {
		options.EnableDeferredCommit = c.GlobalBool(enableDeferredCommitArgName)
	}
	if c.GlobalIsSet(resourcePartitionArgName) {
		rpID, err := guid.FromString(c.GlobalString(resourcePartitionArgName))
		if err != nil {
			logrus.Fatalf("Failed to parse resource partition GUID: %v", err)
		}
		options.ResourcePartitionID = &rpID
	}
	// TODO: create common arg for console pipe and set `uvmConsolePipe` as the default value
	// Always set the console pipe in uvmboot, it helps with testing/debugging
	options.ConsolePipe = uvmConsolePipe
	return nil
}

// todo: add a context here to propagate cancel/timeouts to runFunc uvm

func runMany(c *cli.Context, runFunc uvmRunFunc) {
	// urfave/cli v1 initializes command and global IsSet state lazily.
	// Populate both maps before worker goroutines begin reading them.
	_ = c.IsSet("help")
	_ = c.GlobalIsSet("help")

	runVMWorkers(c.GlobalInt(countArgName), c.GlobalInt(parallelArgName), c.GlobalBool(measureArgName), runFunc)
}

func runVMWorkers(count, parallelCount int, measure bool, runFunc uvmRunFunc) {

	var wg sync.WaitGroup
	wg.Add(parallelCount)
	workChan := make(chan int)
	for i := 0; i < parallelCount; i++ {
		go func() {
			for i := range workChan {
				id := fmt.Sprintf("uvmboot-%d", i)
				if err := runFunc(id); err != nil {
					logrus.WithField("uvm-id", id).WithError(err).Error("failed to run UVM")
				}
			}
			wg.Done()
		}()
	}

	start := time.Now()
	for i := 0; i < count; i++ {
		workChan <- i
	}

	close(workChan)
	wg.Wait()
	if measure {
		fmt.Println("Elapsed time:", time.Since(start))
	}
}

func unrecognizedError(name, value string) error {
	return fmt.Errorf("unrecognized value '%s' for option %s", name, value)
}
