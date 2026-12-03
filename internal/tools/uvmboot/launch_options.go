//go:build windows

package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/Microsoft/go-winio/pkg/guid"
	"github.com/Microsoft/hcsshim/internal/sibling"
	"github.com/Microsoft/hcsshim/internal/uvm"
	"github.com/urfave/cli"
)

// launchOptions is the native LCOW input. CLI presence is captured once, before
// workers start; configuration callers construct these values without CLI state.
type launchOptions struct {
	Count, Parallel                  int
	Measure, GCS, TTY                bool
	RequireGuestSuccess              bool
	DisableTimeSync                  bool
	Resources                        []sibling.VMResources
	ProcessorsSet, MemorySet         bool
	AllowOvercommit, DeferredCommit  *bool
	ResourcePartition                string
	Annotations                      []string
	BootFilesPath, RootFSType        string
	KernelFile, KernelArgs           string
	KernelDirect                     bool
	ConsolePipe                      string
	ExecCommandLine, ExecFile        string
	ForwardStdout, ForwardStderr     bool
	OutputHandling                   string
	VpMemMaxCount                    uint
	VpMemMaxSize                     uint64
	SCSIMounts, Shares               []mount
	VPMemMounts                      []string
	SecurityPolicy, SecurityEnforcer string
	SecurityHardware                 bool
	ProtectedSharedMemory            bool
	SharedMemoryName                 string
	SharedMemorySize                 uint64
	SharedMemoryObserve              time.Duration
	SharedMemoryTwoUVM               bool
	SharedMemoryMappingOnly          bool
	SharedMemoryGuestInventory       bool
	SharedMemoryGuestModule          string
	SiblingBusGuestModule            string
	SiblingDiodeUplink               bool
	SiblingVsockOnly                 bool
	SiblingGCSRelay                  bool
	SiblingInteractive               bool
	SiblingSession                   string
	SiblingStorageBackends           string
	SiblingStorageRoot               bool
	ValidateStorageBackends          bool
	PageMetadataOutput               string
	UnikraftPackage                  string
	DiodePartitionSealMask           uint64
	WorkloadPartitionSealMask        uint64
	PartitionSealPausePrefix         string
	CPUGroupLPs                      string
	CPUGroupPriorities               string
	BaselineNIC, BaselinePair        string
	BenchSeconds                     int
	SiblingTests                     string
	selected                         map[string]bool
}

func (o *launchOptions) isSet(name string) bool { return o.selected[name] }

func launchOptionsFromCLI(c *cli.Context) (*launchOptions, error) {
	resources, err := resolvedVMResources(c)
	if err != nil {
		return nil, err
	}
	o := snapshotLaunchOptions(c)
	o.Resources = resources
	return o, nil
}

func snapshotLaunchOptions(c *cli.Context) *launchOptions {
	o := &launchOptions{
		Count: c.GlobalInt(countArgName), Parallel: c.GlobalInt(parallelArgName),
		Measure: c.GlobalBool(measureArgName), GCS: useGCS, TTY: lcowUseTerminal,
		DisableTimeSync:   lcowDisableTimeSync,
		ProcessorsSet:     c.GlobalIsSet(vmCPUsArgName) || c.GlobalIsSet(cpusArgName),
		MemorySet:         c.GlobalIsSet(vmMemoryArgName) || c.GlobalIsSet(memoryArgName),
		ResourcePartition: c.GlobalString(resourcePartitionArgName),
		Annotations:       append([]string(nil), c.StringSlice(annotationsArgName)...),
		BootFilesPath:     c.String(bootFilesPathArgName), RootFSType: c.String(rootFSTypeArgName),
		KernelFile: c.String(kernelFileArgName), KernelArgs: c.String(kernelArgsArgName),
		KernelDirect: c.Bool(kernelDirectArgName), ConsolePipe: c.String(consolePipeArgName),
		ExecCommandLine: c.String(execCommandLineArgName), ExecFile: c.String(execFileArgName),
		ForwardStdout: c.Bool(forwardStdoutArgName), ForwardStderr: c.Bool(forwardStderrArgName),
		OutputHandling: c.String(outputHandlingArgName),
		VpMemMaxCount:  c.Uint(vpMemMaxCountArgName), VpMemMaxSize: c.Uint64(vpMemMaxSizeArgName),
		SCSIMounts:     parseMounts(context.Background(), c, scsiMountsArgName),
		Shares:         parseMounts(context.Background(), c, shareFilesArgName),
		VPMemMounts:    append([]string(nil), c.StringSlice(vpmemMountsArgName)...),
		SecurityPolicy: c.String(securityPolicyArgName), SecurityEnforcer: c.String(securityPolicyEnforcerArgName),
		SecurityHardware: c.Bool(securityHardwareFlag), ProtectedSharedMemory: c.Bool(protectedSharedMemoryArgName),
		SharedMemoryName: c.String(sharedMemoryNameArgName), SharedMemorySize: c.Uint64(sharedMemorySizeArgName),
		SharedMemoryObserve:        c.Duration(sharedMemoryObserveArgName),
		SharedMemoryTwoUVM:         c.Bool(sharedMemoryTwoUVMArgName),
		SharedMemoryMappingOnly:    c.Bool(sharedMemoryMappingOnlyArgName),
		SharedMemoryGuestInventory: c.Bool(sharedMemoryGuestInventoryArgName),
		SharedMemoryGuestModule:    c.String(sharedMemoryGuestModuleArgName),
		SiblingBusGuestModule:      c.String(siblingBusGuestModuleArgName),
		SiblingDiodeUplink:         c.Bool(siblingDiodeUplinkArgName), SiblingVsockOnly: c.Bool(siblingVsockOnlyArgName),
		SiblingGCSRelay: c.Bool(siblingGCSRelayArgName), SiblingInteractive: c.Bool(siblingInteractiveArgName),
		SiblingSession: c.String(siblingSessionArgName), SiblingStorageBackends: c.String(siblingStorageBackendsArgName),
		SiblingStorageRoot: c.Bool(siblingStorageRootArgName), ValidateStorageBackends: c.Bool(validateStorageBackendsArgName),
		PageMetadataOutput: c.String(pageMetadataOutputArgName), UnikraftPackage: c.String(unikraftPackageArgName),
		DiodePartitionSealMask:    c.Uint64(diodePartitionSealMaskArgName),
		WorkloadPartitionSealMask: c.Uint64(workloadPartitionSealMaskArgName),
		PartitionSealPausePrefix:  c.String(partitionSealPausePrefixArgName),
		CPUGroupLPs:               c.String(cpuGroupLPsArgName), CPUGroupPriorities: c.String(cpuGroupPrioritiesArgName),
		BaselineNIC: c.String(baselineNICArgName), BaselinePair: c.String(baselinePairArgName),
		BenchSeconds: c.Int(benchSecondsArgName), SiblingTests: c.String(siblingTestsArgName),
		selected: make(map[string]bool),
	}
	for _, flag := range lcowFlags() {
		for _, name := range strings.Split(flag.GetName(), ",") {
			o.selected[name] = c.IsSet(name)
		}
		o.selected[vmCPUsArgName] = c.GlobalIsSet(vmCPUsArgName)
		o.selected[vmMemoryArgName] = c.GlobalIsSet(vmMemoryArgName)
	}
	if c.GlobalIsSet(allowOvercommitArgName) {
		value := c.GlobalBool(allowOvercommitArgName)
		o.AllowOvercommit = &value
	}
	if c.GlobalIsSet(enableDeferredCommitArgName) {
		value := c.GlobalBool(enableDeferredCommitArgName)
		o.DeferredCommit = &value
	}
	return o
}

func validateLaunchUnikraftResources(o *launchOptions, memoryMB uint64) error {
	resource := sibling.VMResources{ProcessorCount: 1, MemoryMB: memoryMB + 2}
	if o.isSet(vmCPUsArgName) {
		resource.ProcessorCount = o.Resources[0].ProcessorCount
	}
	if o.isSet(vmMemoryArgName) {
		resource.MemoryMB = o.Resources[0].MemoryMB
	}
	return resource.ValidateUnikraft(memoryMB)
}

func applyLaunchVMOptions(o *launchOptions, options *uvm.Options) error {
	if o.ProcessorsSet || o.MemorySet {
		index, err := vmIndex(options.ID, len(o.Resources))
		if err != nil {
			return err
		}
		resource := o.Resources[index]
		if !o.ProcessorsSet {
			resource.ProcessorCount = options.ProcessorCount
		}
		if !o.MemorySet {
			resource.MemoryMB = options.MemorySizeInMB
		}
		resource.Apply(options)
	}
	if o.AllowOvercommit != nil {
		options.AllowOvercommit = *o.AllowOvercommit
	}
	if o.DeferredCommit != nil {
		options.EnableDeferredCommit = *o.DeferredCommit
	}
	if o.ResourcePartition != "" {
		id, err := guid.FromString(o.ResourcePartition)
		if err != nil {
			return fmt.Errorf("invalid resource partition: %w", err)
		}
		options.ResourcePartitionID = &id
	}
	options.ConsolePipe = uvmConsolePipe
	return nil
}
