//go:build windows

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/Microsoft/hcsshim/internal/cpugroup"
	"github.com/Microsoft/hcsshim/internal/sibling"
	"github.com/Microsoft/hcsshim/internal/uvm"
	"github.com/Microsoft/hcsshim/internal/winapi"
	"github.com/urfave/cli"
)

type launchConfig struct {
	Version            int                   `json:"version"`
	Boot               launchBoot            `json:"boot"`
	VMs                []launchVM            `json:"vms"`
	Services           launchServices        `json:"services"`
	Sibling            *launchSibling        `json:"sibling,omitempty"`
	Storage            launchStorage         `json:"storage"`
	Process            launchProcess         `json:"process"`
	PartitionSeals     *launchPartitionSeals `json:"partition_seals,omitempty"`
	SessionPath        string                `json:"session_path,omitempty"`
	PageMetadataOutput string                `json:"page_metadata_output,omitempty"`
}

type launchBoot struct {
	Directory        string            `json:"directory"`
	RootFS           string            `json:"root_fs"`
	SecurityHardware bool              `json:"security_hardware"`
	SecurityPolicy   *string           `json:"security_policy,omitempty"`
	SecurityEnforcer string            `json:"security_enforcer,omitempty"`
	NoVerity         bool              `json:"no_verity,omitempty"`
	KernelFile       string            `json:"kernel_file,omitempty"`
	KernelArgs       *string           `json:"kernel_args,omitempty"`
	KernelDirect     *bool             `json:"kernel_direct,omitempty"`
	VPMemCount       *uint             `json:"vpmem_count,omitempty"`
	VPMemSizeMB      *uint64           `json:"vpmem_size_mb,omitempty"`
	Annotations      map[string]string `json:"annotations,omitempty"`
}

type launchVM struct {
	Role             string   `json:"role"`
	ProcessorCount   int32    `json:"processor_count"`
	MemoryMB         uint64   `json:"memory_mb"`
	CPUGroupLPs      []uint32 `json:"cpu_group_lps,omitempty"`
	CPUGroupPriority *uint32  `json:"cpu_group_priority,omitempty"`
}

type launchServices struct {
	GCS             bool `json:"gcs"`
	Interactive     bool `json:"interactive"`
	DisableTimeSync bool `json:"disable_time_sync,omitempty"`
}

type launchSibling struct {
	SharedMemoryBytes uint64 `json:"shared_memory_bytes"`
	GuestModule       string `json:"guest_module,omitempty"`
	BusModule         string `json:"bus_module"`
	Network           string `json:"network"`
	Uplink            bool   `json:"uplink"`
	Protected         bool   `json:"protected"`
	UnikraftPackage   string `json:"unikraft_package,omitempty"`
}

type launchStorage struct {
	BackendPlan  string        `json:"backend_plan,omitempty"`
	MediatedRoot bool          `json:"mediated_root"`
	MediateGCS   bool          `json:"mediate_gcs"`
	Shares       []launchMount `json:"shares,omitempty"`
	SCSI         []launchMount `json:"scsi,omitempty"`
	VPMem        []string      `json:"vpmem,omitempty"`
}

type launchMount struct {
	HostPath  string `json:"host_path"`
	GuestPath string `json:"guest_path,omitempty"`
	Writable  bool   `json:"writable"`
}

type launchProcess struct {
	Command        *string `json:"command,omitempty"`
	CommandFile    string  `json:"command_file,omitempty"`
	TTY            bool    `json:"tty"`
	ForwardStdout  bool    `json:"forward_stdout"`
	ForwardStderr  bool    `json:"forward_stderr"`
	OutputHandling string  `json:"output_handling,omitempty"`
	ConsolePipe    *string `json:"console_pipe,omitempty"`
}

type launchPartitionSeals struct {
	Diode       *uint64 `json:"diode,omitempty,string"`
	Workload    *uint64 `json:"workload,omitempty,string"`
	PausePrefix string  `json:"pause_prefix,omitempty"`
}

func launchConfigCommand(name string) cli.Command {
	return cli.Command{
		Name: name,
		Usage: map[string]string{
			"plan":  "Validate and print a standalone LCOW launch configuration without acquiring VM resources",
			"start": "Run a standalone LCOW launch from a versioned configuration",
		}[name],
		Flags: []cli.Flag{cli.StringFlag{Name: "config", Usage: "Versioned launch JSON `file`"}},
		Action: func(c *cli.Context) error {
			if c.NArg() != 0 || c.String("config") == "" {
				return errors.New("requires --config <file> and no positional arguments")
			}
			for _, flag := range c.GlobalFlagNames() {
				if flag != "debug" && c.GlobalIsSet(flag) {
					return fmt.Errorf("--%s cannot override a launch configuration", flag)
				}
				if name == "start" && !winapi.IsElevated() {
					return errors.New("start must be run in an elevated context")
				}
			}
			config, options, err := loadLaunchConfig(c.String("config"))
			if err != nil {
				return err
			}
			if name == "plan" {
				return json.NewEncoder(c.App.Writer).Encode(config)
			}
			return runLCOWLaunch(options)
		},
	}
}

func loadLaunchConfig(path string) (*launchConfig, *launchOptions, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, nil, err
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer file.Close()
	config, err := decodeLaunchConfig(file)
	if err != nil {
		return nil, nil, fmt.Errorf("decode launch configuration: %w", err)
	}
	config.resolvePaths(filepath.Dir(path))
	options, err := config.options()
	if err != nil {
		return nil, nil, err
	}
	if err := preflightLaunchConfig(config, options); err != nil {
		return nil, nil, err
	}
	return config, options, nil
}

func decodeLaunchConfig(reader io.Reader) (*launchConfig, error) {
	data, err := io.ReadAll(io.LimitReader(reader, (64<<10)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > 64<<10 {
		return nil, errors.New("launch configuration exceeds 64 KiB")
	}
	tokens := json.NewDecoder(bytes.NewReader(data))
	first, err := tokens.Token()
	if err != nil || first != json.Delim('{') {
		return nil, errors.New("launch configuration must be an object")
	}
	if err := checkLaunchObject(tokens); err != nil {
		return nil, err
	}
	if _, err := tokens.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("launch configuration contains trailing data")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var config launchConfig
	if err := decoder.Decode(&config); err != nil {
		return nil, err
	}
	if config.Version != 1 {
		return nil, errors.New("launch configuration requires version 1")
	}
	return &config, nil
}

func checkLaunchObject(decoder *json.Decoder) error {
	seen := map[string]bool{}
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return err
		}
		name, ok := key.(string)
		if !ok {
			return errors.New("launch object requires string keys")
		}
		if seen[strings.ToLower(name)] {
			return fmt.Errorf("duplicate launch field %q", name)
		}
		seen[strings.ToLower(name)] = true
		if err := checkLaunchValue(decoder); err != nil {
			return err
		}
	}
	_, err := decoder.Token()
	return err
}

func checkLaunchValue(decoder *json.Decoder) error {
	value, err := decoder.Token()
	if err != nil {
		return err
	}
	if value == nil {
		return errors.New("launch fields cannot be null; omit optional fields instead")
	}
	switch value {
	case json.Delim('{'):
		return checkLaunchObject(decoder)
	case json.Delim('['):
		for decoder.More() {
			if err := checkLaunchValue(decoder); err != nil {
				return err
			}
		}
		_, err = decoder.Token()
	}
	return err
}

func (c *launchConfig) resolvePaths(directory string) {
	resolve := func(path *string) {
		if *path != "" && !filepath.IsAbs(*path) {
			*path = filepath.Join(directory, *path)
		}
	}
	for _, path := range []*string{&c.Boot.Directory, &c.SessionPath, &c.PageMetadataOutput,
		&c.Storage.BackendPlan, &c.Process.CommandFile} {
		resolve(path)
	}
	if c.Sibling != nil {
		resolve(&c.Sibling.GuestModule)
		resolve(&c.Sibling.BusModule)
		resolve(&c.Sibling.UnikraftPackage)
	}
	if c.PartitionSeals != nil {
		resolve(&c.PartitionSeals.PausePrefix)
	}
	for _, mounts := range [][]launchMount{c.Storage.Shares, c.Storage.SCSI} {
		for i := range mounts {
			resolve(&mounts[i].HostPath)
		}
	}
	for i := range c.Storage.VPMem {
		resolve(&c.Storage.VPMem[i])
	}
}

func (c *launchConfig) options() (*launchOptions, error) {
	if c.Version != 1 || c.Boot.Directory == "" {
		return nil, errors.New("launch requires version 1 and a boot directory")
	}
	if c.Boot.RootFS != "none" && c.Boot.RootFS != "vhd" && c.Boot.RootFS != "initrd" {
		return nil, errors.New("boot.root_fs must be none, vhd or initrd")
	}
	if c.Boot.SecurityHardware && c.Boot.RootFS != "none" {
		return nil, errors.New("hardware security requires boot.root_fs none")
	}
	if c.Boot.NoVerity && !c.Boot.SecurityHardware {
		return nil, errors.New("no_verity requires hardware security")
	}
	if c.Boot.KernelFile != "" && c.Boot.KernelFile != "kernel" && c.Boot.KernelFile != "vmlinux" {
		return nil, errors.New("boot.kernel_file must be kernel or vmlinux")
	}
	if c.Boot.VPMemCount != nil && *c.Boot.VPMemCount > 128 {
		return nil, errors.New("boot.vpmem_count exceeds 128")
	}
	if c.Boot.VPMemSizeMB != nil && *c.Boot.VPMemSizeMB > ^uint64(0)/(1<<20) {
		return nil, errors.New("boot.vpmem_size_mb overflows bytes")
	}
	if (c.Sibling == nil && (len(c.VMs) != 1 || c.VMs[0].Role != "guest")) ||
		(c.Sibling != nil && (len(c.VMs) != 2 || c.VMs[0].Role != "diode" || c.VMs[1].Role != "workload")) {
		return nil, errors.New("vms must be [guest], or [diode, workload] with sibling transport")
	}
	if c.Services.Interactive && (!c.Services.GCS || c.Sibling == nil || c.SessionPath == "") {
		return nil, errors.New("interactive services require GCS, sibling transport and session_path")
	}
	if !c.Services.Interactive && c.SessionPath != "" {
		return nil, errors.New("session_path requires interactive services")
	}
	if strings.ContainsRune(c.SessionPath, '\x00') {
		return nil, errors.New("session_path cannot contain NUL")
	}
	if c.Storage.MediateGCS && !c.Storage.MediatedRoot {
		return nil, errors.New("GCS mediation requires mediated root")
	}
	for _, path := range c.Storage.VPMem {
		if path == "" {
			return nil, errors.New("VPMem disks require nonempty host paths")
		}
	}
	if c.Sibling == nil && (c.Storage.BackendPlan != "" || c.Storage.MediatedRoot || c.Storage.MediateGCS) {
		return nil, errors.New("storage mediation requires sibling transport")
	}
	if c.Process.Command != nil && (strings.TrimSpace(*c.Process.Command) == "" || c.Process.CommandFile != "") {
		return nil, errors.New("process command must be nonempty and cannot accompany command_file")
	}
	if c.Process.OutputHandling != "" && c.Process.OutputHandling != "stdout" {
		return nil, errors.New("process.output_handling must be stdout")
	}
	if c.Process.TTY && !c.Services.GCS {
		return nil, errors.New("process.tty requires GCS")
	}
	o := &launchOptions{
		Count: len(c.VMs), Parallel: len(c.VMs), ProcessorsSet: true, MemorySet: true, RequireGuestSuccess: true,
		GCS: c.Services.GCS, SiblingInteractive: c.Services.Interactive, TTY: c.Process.TTY,
		DisableTimeSync: c.Services.DisableTimeSync, BootFilesPath: c.Boot.Directory, RootFSType: c.Boot.RootFS,
		SecurityHardware: c.Boot.SecurityHardware, SecurityEnforcer: c.Boot.SecurityEnforcer,
		KernelFile: c.Boot.KernelFile, ExecFile: c.Process.CommandFile,
		ForwardStdout: c.Process.ForwardStdout, ForwardStderr: c.Process.ForwardStderr,
		OutputHandling: c.Process.OutputHandling, SiblingSession: c.SessionPath,
		SiblingStorageBackends: c.Storage.BackendPlan, SiblingStorageRoot: c.Storage.MediatedRoot,
		SiblingGCSRelay: c.Storage.MediateGCS, VPMemMounts: append([]string(nil), c.Storage.VPMem...),
		PageMetadataOutput: c.PageMetadataOutput, BenchSeconds: 15,
		selected: map[string]bool{
			bootFilesPathArgName: true, rootFSTypeArgName: true,
			securityHardwareFlag: c.Boot.SecurityHardware, noVerityBoot: c.Boot.NoVerity,
			kernelFileArgName: c.Boot.KernelFile != "", forwardStdoutArgName: true, forwardStderrArgName: true,
			outputHandlingArgName:  c.Process.OutputHandling != "",
			execCommandLineArgName: c.Process.Command != nil, execFileArgName: c.Process.CommandFile != "",
			siblingSessionArgName: c.SessionPath != "", pageMetadataOutputArgName: c.PageMetadataOutput != "",
			siblingStorageBackendsArgName: c.Storage.BackendPlan != "",
			siblingStorageRootArgName:     c.Storage.MediatedRoot, siblingGCSRelayArgName: c.Storage.MediateGCS,
			scsiMountsArgName: len(c.Storage.SCSI) != 0, vpmemMountsArgName: len(c.Storage.VPMem) != 0,
			shareFilesArgName: len(c.Storage.Shares) != 0,
			vmCPUsArgName:     true, vmMemoryArgName: true,
		},
	}
	if c.Boot.SecurityPolicy != nil {
		o.SecurityPolicy, o.selected[securityPolicyArgName] = *c.Boot.SecurityPolicy, true
	}
	if c.Boot.SecurityEnforcer != "" {
		o.selected[securityPolicyEnforcerArgName] = true
	}
	if c.Boot.KernelDirect != nil {
		o.KernelDirect, o.selected[kernelDirectArgName] = *c.Boot.KernelDirect, true
	}
	if c.Boot.KernelArgs != nil {
		o.KernelArgs, o.selected[kernelArgsArgName] = *c.Boot.KernelArgs, true
	}
	if c.Boot.VPMemCount != nil {
		o.VpMemMaxCount, o.selected[vpMemMaxCountArgName] = *c.Boot.VPMemCount, true
	}
	if c.Boot.VPMemSizeMB != nil {
		o.VpMemMaxSize, o.selected[vpMemMaxSizeArgName] = *c.Boot.VPMemSizeMB, true
	}
	if c.Process.Command != nil {
		o.ExecCommandLine = *c.Process.Command
	}
	if c.Process.ConsolePipe != nil {
		o.ConsolePipe, o.selected[consolePipeArgName] = *c.Process.ConsolePipe, true
	}
	for key, value := range c.Boot.Annotations {
		if key == "" || strings.ContainsAny(key, "=\x00") {
			return nil, fmt.Errorf("invalid annotation key %q", key)
		}
		o.Annotations = append(o.Annotations, key+"="+value)
	}
	sort.Strings(o.Annotations)
	var lps, priorities []string
	for _, vm := range c.VMs {
		o.Resources = append(o.Resources, sibling.VMResources{ProcessorCount: vm.ProcessorCount, MemoryMB: vm.MemoryMB})
		if len(vm.CPUGroupLPs) != 0 {
			_, key, err := cpugroup.CanonicalLPs(vm.CPUGroupLPs)
			if err != nil {
				return nil, err
			}
			lps = append(lps, key)
		}
		if vm.CPUGroupPriority != nil {
			if *vm.CPUGroupPriority > cpugroup.MaxSchedulingPriority {
				return nil, errors.New("CPU group priority must be in 0..7")
			}
			priorities = append(priorities, strconv.FormatUint(uint64(*vm.CPUGroupPriority), 10))
		}
	}
	if err := sibling.ValidateVMResources(o.Resources); err != nil {
		return nil, err
	}
	if (len(lps) != 0 && len(lps) != len(c.VMs)) ||
		(len(priorities) != 0 && (len(priorities) != len(c.VMs) || len(lps) == 0)) {
		return nil, errors.New("CPU affinities and selected priorities must cover every VM")
	}
	o.CPUGroupLPs, o.CPUGroupPriorities = strings.Join(lps, ";"), strings.Join(priorities, ",")
	o.selected[cpuGroupPrioritiesArgName] = len(priorities) != 0
	for i, entries := range [][]launchMount{c.Storage.SCSI, c.Storage.Shares} {
		for _, entry := range entries {
			if entry.HostPath == "" || (i == 0 && entry.GuestPath != "") ||
				(i == 1 && (!strings.HasPrefix(entry.GuestPath, "/") || strings.ContainsRune(entry.GuestPath, '\x00'))) {
				return nil, errors.New("mounts require a host path, SCSI without a guest path, and shares with an absolute guest path")
			}
			m := mount{host: entry.HostPath, guest: entry.GuestPath, writable: entry.Writable}
			if i == 0 {
				o.SCSIMounts = append(o.SCSIMounts, m)
			} else {
				o.Shares = append(o.Shares, m)
			}
		}
	}
	if s := c.Sibling; s != nil {
		if !c.Services.GCS || !c.Services.Interactive ||
			s.SharedMemoryBytes < 1<<20 || s.SharedMemoryBytes > 0x7ffff000 || s.SharedMemoryBytes%4096 != 0 ||
			s.BusModule == "" || (s.Network != "routed" && s.Network != "vsock") {
			return nil, errors.New("sibling launch requires interactive GCS, page-aligned shared memory in 1 MiB..2 GiB, bus_module and routed/vsock network")
		}
		o.SharedMemorySize, o.SiblingBusGuestModule = s.SharedMemoryBytes, s.BusModule
		o.SharedMemoryGuestModule, o.UnikraftPackage = s.GuestModule, s.UnikraftPackage
		o.SiblingDiodeUplink, o.SiblingVsockOnly = s.Uplink, s.Network == "vsock"
		o.ProtectedSharedMemory, o.SharedMemoryTwoUVM = s.Protected, !s.Protected
		o.selected[protectedSharedMemoryArgName] = s.Protected
		o.selected[sharedMemoryTwoUVMArgName] = !s.Protected
		o.selected[siblingVsockOnlyArgName] = s.Network == "vsock"
		o.selected[unikraftPackageArgName] = s.UnikraftPackage != ""
		o.selected[sharedMemorySizeArgName], o.selected[siblingBusGuestModuleArgName] = true, true
		o.selected[sharedMemoryGuestModuleArgName] = s.GuestModule != ""
		if !s.Protected && s.UnikraftPackage == "" && s.GuestModule == "" {
			return nil, errors.New("ordinary Linux sibling transport requires guest_module")
		}
		if s.Protected && (s.Network != "routed" || !s.Uplink || s.GuestModule != "" || s.UnikraftPackage != "") {
			return nil, errors.New("protected transport requires routed Linux with an uplink and no ordinary mapper or appliance")
		}
		if s.Network == "vsock" && (c.Storage.BackendPlan != "" || c.Storage.MediatedRoot || c.Storage.MediateGCS) {
			return nil, errors.New("socket-only transport does not support storage or GCS mediation")
		}
		if !s.Protected && s.Network == "routed" && (c.Process.Command != nil || c.Process.CommandFile != "") {
			return nil, errors.New("caller commands on sibling transport require the vsock network")
		}
	}
	if s := c.PartitionSeals; s != nil {
		if c.Sibling == nil || !c.Sibling.Protected {
			return nil, errors.New("partition_seals requires protected sibling transport")
		}
		if s.Diode != nil {
			o.DiodePartitionSealMask, o.selected[diodePartitionSealMaskArgName] = *s.Diode, true
		}
		if s.Workload != nil {
			o.WorkloadPartitionSealMask, o.selected[workloadPartitionSealMaskArgName] = *s.Workload, true
		}
		o.PartitionSealPausePrefix = s.PausePrefix
		o.selected[partitionSealPausePrefixArgName] = s.PausePrefix != ""
	}
	return o, nil
}

func preflightLaunchConfig(c *launchConfig, options *launchOptions) error {
	if !filepath.IsAbs(c.Boot.Directory) || strings.ContainsRune(c.Boot.Directory, '\x00') {
		return errors.New("boot directory must resolve to an absolute path")
	}
	info, err := os.Stat(c.Boot.Directory)
	if err != nil {
		return fmt.Errorf("inspect boot directory: %w", err)
	}
	if !info.IsDir() {
		return errors.New("boot directory is not a directory")
	}
	paths := []string{options.SharedMemoryGuestModule, options.SiblingBusGuestModule, options.ExecFile}
	paths = append(paths, c.Storage.VPMem...)
	for kind, entries := range [][]launchMount{c.Storage.Shares, c.Storage.SCSI} {
		for _, entry := range entries {
			info, err := os.Stat(entry.HostPath)
			if err != nil {
				return fmt.Errorf("inspect mount %q: %w", entry.HostPath, err)
			}
			if !info.Mode().IsRegular() && (kind == 1 || !info.IsDir()) {
				return fmt.Errorf("unsupported mount input: %s", entry.HostPath)
			}
		}
	}
	for i := range c.VMs {
		if i == 0 && options.UnikraftPackage != "" {
			continue
		}
		native, err := createLCOWOptions(context.Background(), options, fmt.Sprintf("uvmboot-%d", i))
		if err != nil {
			return err
		}
		if err := uvm.VerifyOptions(context.Background(), native); err != nil {
			return err
		}
		files := []string{native.KernelFile, native.RootFSFile}
		if native.GuestStateFilePath != "" {
			files = []string{native.GuestStateFilePath, native.DmVerityRootFsVhd}
		}
		for _, file := range files {
			if file != "" {
				paths = append(paths, filepath.Join(native.BootFilesPath, file))
			}
		}
	}
	for _, path := range paths {
		if path == "" {
			continue
		}
		info, err := os.Stat(path)
		if err != nil {
			return fmt.Errorf("inspect launch input %q: %w", path, err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("launch input is not a regular file: %s", path)
		}
	}
	if err := validateProtectedPartitionCLI(options); err != nil {
		return err
	}
	if err := validatePageMetadataOptions(options); err != nil {
		return err
	}
	if options.ProtectedSharedMemory {
		_, err := preflightProtectedSiblingProfile(options)
		return err
	}
	if err := validateSiblingVsockOnly(options); err != nil {
		return err
	}
	plan, err := loadSiblingStoragePlan(options)
	if err != nil {
		return err
	}
	_, err = loadUnikraftConfig(options, plan)
	return err
}
