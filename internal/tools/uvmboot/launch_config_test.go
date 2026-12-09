//go:build windows

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urfave/cli"
)

func launchConfigFixture() *launchConfig {
	return &launchConfig{
		Version: 1,
		Boot:    launchBoot{Directory: `C:\boot`, RootFS: "none", SecurityHardware: true},
		VMs: []launchVM{{Role: "diode", ProcessorCount: 1, MemoryMB: 512},
			{Role: "workload", ProcessorCount: 4, MemoryMB: 8192}},
		Services: launchServices{GCS: true, Interactive: true},
		Sibling: &launchSibling{SharedMemoryBytes: 2 << 20, GuestModule: `C:\tools\mapper.ko`,
			BusModule: `C:\tools\sibling_bus.ko`, Network: "routed", Uplink: true},
		SessionPath: `C:\state\selected.json`,
		Process:     launchProcess{ForwardStdout: true, ForwardStderr: true, OutputHandling: "stdout"},
	}
}

func TestLaunchConfigRejectsAmbiguousJSON(t *testing.T) {
	valid, err := json.Marshal(launchConfigFixture())
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{
		"unknown":       strings.Replace(string(valid), `"version":1`, `"version":1,"old_flags":[]`, 1),
		"duplicate":     strings.Replace(string(valid), `"version":1`, `"version":1,"Version":1`, 1),
		"nested":        strings.Replace(string(valid), `"gcs":true`, `"gcs":true,"gcs":false`, 1),
		"version":       strings.Replace(string(valid), `"version":1`, `"version":2`, 1),
		"null":          strings.Replace(string(valid), `"gcs":true`, `"gcs":null`, 1),
		"string_bool":   strings.Replace(string(valid), `"gcs":true`, `"gcs":"true"`, 1),
		"numeric_mask":  `{"version":1,"partition_seals":{"diode":0}}`,
		"overflow_mask": `{"version":1,"partition_seals":{"diode":"18446744073709551616"}}`,
		"trailing":      string(valid) + "{}",
		"oversized":     string(valid) + strings.Repeat(" ", 64<<10),
		"array":         "[]",
		"truncated":     `{"boot":{"directory":`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := decodeLaunchConfig(strings.NewReader(data)); err == nil {
				t.Fatal("accepted invalid launch configuration")
			}
		})
	}
}

func TestLaunchConfigRejectsInconsistentPlans(t *testing.T) {
	for name, mutate := range map[string]func(*launchConfig){
		"role_order":     func(c *launchConfig) { c.VMs[0].Role = "workload" },
		"zero_cpus":      func(c *launchConfig) { c.VMs[1].ProcessorCount = 0 },
		"zero_memory":    func(c *launchConfig) { c.VMs[0].MemoryMB = 0 },
		"partial_pins":   func(c *launchConfig) { c.VMs[0].CPUGroupLPs = []uint32{1, 2} },
		"no_gcs":         func(c *launchConfig) { c.Services.GCS = false },
		"no_session":     func(c *launchConfig) { c.SessionPath = "" },
		"nul_session":    func(c *launchConfig) { c.SessionPath += "\x00" },
		"empty_disk":     func(c *launchConfig) { c.Storage.VPMem = []string{""} },
		"no_interactive": func(c *launchConfig) { c.Services.Interactive = false },
		"bad_geometry":   func(c *launchConfig) { c.Sibling.SharedMemoryBytes++ },
		"bad_network":    func(c *launchConfig) { c.Sibling.Network = "openshell" },
		"missing_mapper": func(c *launchConfig) { c.Sibling.GuestModule = "" },
		"gcs_route":      func(c *launchConfig) { c.Storage.MediateGCS = true },
		"ordinary_seal":  func(c *launchConfig) { c.PartitionSeals = &launchPartitionSeals{} },
		"ambiguous_exec": func(c *launchConfig) {
			command := "true"
			c.Process.Command, c.Process.CommandFile = &command, `C:\command.sh`
		},
		"invalid_share": func(c *launchConfig) { c.Storage.Shares = []launchMount{{HostPath: `C:\data`}} },
	} {
		t.Run(name, func(t *testing.T) {
			config := launchConfigFixture()
			mutate(config)
			if _, err := config.options(); err == nil {
				t.Fatal("accepted inconsistent launch plan")
			}
		})
	}
}

func TestLaunchConfigProtectedMaskPresenceAndResources(t *testing.T) {
	config := launchConfigFixture()
	config.Sibling.Protected, config.Sibling.GuestModule = true, ""
	config.VMs[0].CPUGroupLPs, config.VMs[1].CPUGroupLPs = []uint32{8, 24}, []uint32{9, 25, 10, 26}
	zero, maximum := uint64(0), uint64(math.MaxUint64)
	config.PartitionSeals = &launchPartitionSeals{Diode: &zero, Workload: &maximum}
	data, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeLaunchConfig(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	options, err := decoded.options()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := classifyProtectedSiblingProfile(options); err != nil {
		t.Fatal(err)
	}
	if !options.isSet(diodePartitionSealMaskArgName) || options.DiodePartitionSealMask != 0 ||
		!options.isSet(workloadPartitionSealMaskArgName) || options.WorkloadPartitionSealMask != math.MaxUint64 {
		t.Fatal("lost explicit zero or full-width partition mask")
	}
	native, err := createLCOWOptions(context.Background(), options, "uvmboot-1")
	if err != nil {
		t.Fatal(err)
	}
	if native.ProcessorCount != 4 || native.MemorySizeInMB != 8192 || native.BundleDirectory != "" ||
		native.AllowOvercommit || !native.UseGuestConnection || options.CPUGroupLPs != "8,24;9,10,25,26" {
		t.Fatal("typed configuration changed protected resources or allocated a boot bundle")
	}
	config.PartitionSeals = nil
	options, err = config.options()
	if err != nil || options.isSet(diodePartitionSealMaskArgName) || options.isSet(workloadPartitionSealMaskArgName) {
		t.Fatal("omitted masks became selected")
	}
}

func TestLaunchConfigPathsAndGenericSocketTransport(t *testing.T) {
	config := launchConfigFixture()
	config.Boot.Directory, config.SessionPath = "boot", "session.json"
	config.Sibling.Network = "vsock"
	config.Storage.Shares = []launchMount{{HostPath: "bundle,with'apostrophe.tar", GuestPath: "/run/bundle"}}
	config.Process.CommandFile = "setup.sh"
	root := t.TempDir()
	config.resolvePaths(root)
	options, err := config.options()
	if err != nil {
		t.Fatal(err)
	}
	if err := validateSiblingVsockOnly(options); err != nil {
		t.Fatal(err)
	}
	if options.ExecFile != filepath.Join(root, "setup.sh") ||
		options.Shares[0].host != filepath.Join(root, "bundle,with'apostrophe.tar") ||
		options.Shares[0].guest != "/run/bundle" || !options.SiblingVsockOnly {
		t.Fatal("configuration lost generic commands, share paths or socket-only transport")
	}
}

func TestLaunchPlanIsReadOnlyAndRejectsOverrides(t *testing.T) {
	root := t.TempDir()
	config := &launchConfig{Version: 1, Boot: launchBoot{Directory: ".", RootFS: "vhd", KernelFile: "kernel"},
		VMs:      []launchVM{{Role: "guest", ProcessorCount: 2, MemoryMB: 1024}},
		Services: launchServices{GCS: true}}
	path := filepath.Join(root, "launch.json")
	data, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"kernel", "rootfs.vhd"} {
		if err := os.WriteFile(filepath.Join(root, file), []byte("fixture, not a bootable image"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	before, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	app := cli.NewApp()
	app.Writer, app.ErrWriter = &output, &output
	app.Flags = []cli.Flag{cli.Uint64Flag{Name: cpusArgName}}
	app.Commands = []cli.Command{launchConfigCommand("plan"), launchConfigCommand("start")}
	if err := app.Run([]string{"uvmboot", "plan", "--config", path}); err != nil {
		t.Fatal(err)
	}
	var plan launchConfig
	if err := json.Unmarshal(output.Bytes(), &plan); err != nil || plan.Boot.Directory != root {
		t.Fatalf("plan did not return resolved configuration: %s: %v", output.String(), err)
	}
	after, err := os.ReadDir(root)
	if err != nil || len(before) != len(after) {
		t.Fatal("plan created a session, bundle or other runtime artifact")
	}
	for i := range before {
		if before[i].Name() != after[i].Name() || before[i].Type() != after[i].Type() {
			t.Fatal("plan changed the configuration directory")
		}
	}
	unchanged, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(unchanged, data) {
		t.Fatal("plan changed its input configuration")
	}
	for _, args := range [][]string{
		{"uvmboot", "--cpus", "4", "plan", "--config", path},
		{"uvmboot", "start"},
		{"uvmboot", "start", "--config", path, "unexpected"},
	} {
		if err := app.Run(args); err == nil {
			t.Fatalf("accepted invalid command: %v", args)
		}
	}
	if err := os.Remove(filepath.Join(root, "kernel")); err != nil {
		t.Fatal(err)
	}
	if err := app.Run([]string{"uvmboot", "plan", "--config", path}); err == nil {
		t.Fatal("plan accepted missing boot inputs")
	}
}

func TestLaunchCLISnapshotDoesNotReadChangedFlags(t *testing.T) {
	c := lcowTestContext(t, "--"+execCommandLineArgName, "first")
	options := testLaunchOptions(t, c)
	if err := c.Set(execCommandLineArgName, "second"); err != nil {
		t.Fatal(err)
	}

	command, err := loadExecCommand(options)
	if err != nil || command != "first" {
		t.Fatalf("native launch still reads mutable CLI state: %q, %v", command, err)
	}
}

func TestLaunchPreflightChecksMetadataWithoutCreatingResults(t *testing.T) {
	root := t.TempDir()
	config := launchConfigFixture()
	config.Boot.Directory, config.PageMetadataOutput = root, root
	config.Sibling.GuestModule = filepath.Join(root, "mapper.ko")
	config.Sibling.BusModule = filepath.Join(root, "bus.ko")
	for _, file := range []string{"mapper.ko", "bus.ko", "kernel.vmgs", "rootfs.vhd"} {
		if err := os.WriteFile(filepath.Join(root, file), []byte("fixture"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	options, err := config.options()
	if err != nil {
		t.Fatal(err)
	}
	if err := preflightLaunchConfig(config, options); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 4 {
		t.Fatal("planning allocated a metadata run directory or boot bundle")
	}
	options.PageMetadataOutput = filepath.Join(root, "missing")
	if err := preflightLaunchConfig(config, options); err == nil || !strings.Contains(err.Error(), "page metadata output") {
		t.Fatalf("plan accepted an invalid metadata destination: %v", err)
	}
}
