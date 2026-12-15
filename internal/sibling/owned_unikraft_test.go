//go:build windows

package sibling

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
	"github.com/Microsoft/go-winio/pkg/guid"
	"github.com/Microsoft/hcsshim/internal/diodecontrol"
	hcsschema "github.com/Microsoft/hcsshim/internal/hcs/schema2"
	"github.com/Microsoft/hcsshim/internal/protocol/guestrequest"
	"github.com/Microsoft/hcsshim/internal/timesync"
	"github.com/Microsoft/hcsshim/internal/uvm"
	"github.com/Microsoft/hcsshim/internal/vm/vmutils"
)

func ownedUnikraftParameters() string {
	return "console=ttyS0 libukbus_vmbus.storage_controller=" + guestrequest.ScsiControllerGuids[0] +
		" libukbus_vmbus.storage_luns=0:0:ro libukbus_vmbus.live_storage=1 libukbus_vmbus.uplink_device=0" +
		" libukbus_vmbus.uplink_address=172.31.250.2 libukbus_vmbus.uplink_gateway=172.31.250.1" +
		" libukbus_vmbus.provider_address=10.200.0.1 libukbus_vmbus.peer_address=10.200.0.2" +
		" libukbus_vmbus.provider_mac=02:00:00:00:00:01 libukbus_vmbus.peer_mac=02:00:00:00:00:02"
}

func ownedUnikraftFixture(t *testing.T, parameters string, pages uint64) *Config {
	t.Helper()
	config := testConfig()
	config.SharedMemoryBytes, config.UnikraftPackage = 32<<20, t.TempDir()
	data, err := json.Marshal(map[string]any{
		"guest_arch": "x64",
		"guest_configs": []any{map[string]any{
			"isolation_type": map[string]any{"snp": map[string]string{"injection_type": "restricted"}},
			"image": map[string]any{"snp_linux_direct": map[string]any{
				"processor_count": 1, "memory_page_count": pages,
				"linux": map[string]string{"command_line": parameters},
			}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, contents := range map[string][]byte{"launch-manifest.json": data, "guest.vmgs": []byte("fixture")} {
		if err := os.WriteFile(filepath.Join(config.UnikraftPackage, name), contents, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return config
}

func TestOwnedUnikraftPrebootRootAndNoDiodeGCS(t *testing.T) {
	config := ownedUnikraftFixture(t, ownedUnikraftParameters()+" --", 32768)
	cfg, err := loadOwnedUnikraft(config)
	if err != nil {
		t.Fatal(err)
	}
	base := testOptions()
	base.ProcessorCount, base.MemorySizeInMB = 1, 2048
	workload, diode, err := pairOptions(base, config, "group", &Section{HCSName: "owned", Size: 32 << 20})
	if err != nil {
		t.Fatal(err)
	}
	if err := configureOwnedUnikraft(workload, diode, config, cfg, "unique-pair", ""); err != nil {
		t.Fatal(err)
	}
	if diode.UseGuestConnection || diode.ForwardStdout || diode.ForwardStderr ||
		diode.DmVerityMode || diode.KernelBootOptions != "" || diode.DmVerityRootFsVhd != "" ||
		diode.Appliance == nil || !diode.Appliance.NativeStorageControl ||
		diode.MemorySizeInMB != 130 || diode.ProcessorCount != 1 || diode.VPMemDeviceCount != 0 ||
		diode.SCSIControllerCount != 1 || diode.GuestStateFilePath != "guest.vmgs" ||
		diode.BootFilesPath != config.UnikraftPackage {
		t.Fatalf("native provider retained Linux services or changed its resource layout: %+v", diode)
	}
	root := diode.Appliance.SCSI[guestrequest.ScsiControllerGuids[0]].Attachments["0"]
	if root.Path != filepath.Join(workload.BundleDirectory, vmutils.DefaultDmVerityRootfsVhd) ||
		!root.ReadOnly || root.Type_ != "VirtualDisk" {
		t.Fatalf("permanent boot root is not the workload's copied verified VHD: %+v", root)
	}
	if !workload.UseGuestConnection || !workload.DmVerityMode || !workload.SiblingRoot ||
		workload.MemorySizeInMB != base.MemorySizeInMB || !workload.SecurityPolicyEnabled ||
		workload.SecurityPolicy != base.SecurityPolicy || diode.SecurityPolicy != base.SecurityPolicy ||
		base.Appliance != nil || base.SiblingRoot || base.MemorySizeInMB != 2048 {
		t.Fatal("native provider selection altered workload security, memory or caller options")
	}
	guests := pairShellGuests(&Pair{Workload: new(uvm.UtilityVM), Diode: new(uvm.UtilityVM), unikraft: true})
	if len(guests) != 1 || guests[0].name != "workload" {
		t.Fatal("native appliance attempted to expose a GCS shell")
	}
}

// TestProtectedSharedOwnedUnikraftFirmwareSelection checks that only a protected
// pair with aegis_protected=1 in the diode boot command line gets the protected
// services, and that those services require a workload log consumer.
func TestProtectedSharedOwnedUnikraftFirmwareSelection(t *testing.T) {
	const selected = " libukbus_vmbus.aegis_protected=1"
	parameters := ownedUnikraftParameters() + " libukbus_vmbus.gcs_relay=1"
	for _, sel := range []string{"", selected, selected + selected, " --" + selected, " libukbus_vmbus.aegis_protected=2"} {
		config := ownedUnikraftFixture(t, parameters+sel+" --", 32768)
		config.MediateGCS = true
		if sel != "" {
			if _, err := loadOwnedUnikraft(config); err == nil {
				t.Fatal("ordinary options selected protected-only firmware")
			}
		}
		config.ProtectedShared, config.WorkloadVmbusNoRp, config.Interactive = true, true, true
		cfg, err := loadOwnedUnikraft(config)
		if sel != "" && sel != selected {
			if err == nil {
				t.Fatalf("accepted malformed measured selector %q", sel)
			}
			continue
		}
		if err != nil || cfg.Protected != (sel == selected) {
			t.Fatalf("wrong appliance selection: %+v, %v", cfg, err)
		}
		base := testOptions()
		workload, diode, err := commonPairOptions(base, config, "group")
		if err != nil {
			t.Fatal(err)
		}
		if err := configureOwnedUnikraft(workload, diode, config, cfg, "unique-pair", `C:\fixture\root.vhd`); err != nil {
			t.Fatal(err)
		}
		if diode.Appliance.ProtectedServices != cfg.Protected || diode.UseGuestConnection ||
			!workload.WorkloadVmbusNoRp || diode.WorkloadVmbusNoRp {
			t.Fatal("firmware selection changed participant roles")
		}
		if cfg.Protected {
			workload.ForwardStdout, workload.ForwardStderr = false, false
			if err := configureOwnedUnikraft(workload, diode, config, cfg, "unique-pair", ""); err == nil {
				t.Fatal("full profile admitted without a workload log consumer")
			}
		}
	}
}

// TestProtectedSharedOwnedUnikraftSelectorGrammar rejects boot arguments that
// could make the shim and diode disagree about whether protected services run.
func TestProtectedSharedOwnedUnikraftSelectorGrammar(t *testing.T) {
	const key = "libukbus_vmbus.aegis_protected"
	const selector = key + "=1"
	base := ownedUnikraftParameters() + " libukbus_vmbus.gcs_relay=1"
	for name, command := range map[string]string{
		"quoted-selector":       base + ` "` + selector + `" --`,
		"quoted-selector-value": base + " " + key + `='1' --`,
		"escaped-selector":      base + ` \` + selector + " --",
		"quoted-separator":      base + ` "--" ` + selector + " --",
		"escaped-separator":     base + ` \-- ` + selector + " --",
		"selector-as-argv0":     selector + " " + base + " --",
		"after-separator":       base + " -- " + selector,
		"later-separator":       base + " -- -- " + selector,
		"missing-separator":     base + " " + selector,
		"duplicate-selector":    base + " " + selector + " " + selector + " --",
		"disabled-selector":     base + " " + key + "=0 --",
		"bare-selector":         base + " " + key + " --",
		"alternate-value":       base + " " + key + "=01 --",
		"extra-whitespace":      base + "\u00a0" + selector + " --",
		"form-feed":             base + "\f" + selector + " --",
		"nul-before-separator":  base + " " + selector + "\x00 --",
		"list-hides-selection":  base + " other.list=[ " + selector + " ] --",
		"list-hides-separator":  base + " " + selector + " other.list=[ -- ]",
		"guest-usage":           base + " help " + selector + " --",
		"guest-argv-limit":      base + strings.Repeat(" arg", 60) + " " + selector + " --",
		"short-prefix-hidden":   base + " libukbus_vmbu.aegis_protected=1 --",
		"short-prefix-bare":     base + " libukbus_vmbu.aegis_protected --",
		"empty-prefix-hidden":   base + " .aegis_protected=[1] --",
		"short-prefix-override": base + " " + selector + " libukbus_vmbu.aegis_protected=0 --",
		"short-prefix-list":     base + " " + selector + " libukbus.aegis_protected=[ 0 ] --",
		"short-prefix-relay":    base + " " + selector + " libukbus_vmbu.gcs_relay=0 --",
	} {
		t.Run(name, func(t *testing.T) {
			config := ownedUnikraftFixture(t, command, 32768)
			config.MediateGCS, config.Interactive = true, true
			for _, protected := range []bool{false, true} {
				config.ProtectedShared, config.WorkloadVmbusNoRp = protected, protected
				if cfg, err := loadOwnedUnikraft(config); err == nil {
					t.Fatalf("ambiguous command admitted with protected=%t: %+v", protected, cfg)
				}
			}
		})
	}
	// Quoting and escapes after a real stop token remain application syntax;
	// they cannot alter the guest's interpretation of the boot selector.
	const app = ` -- 'argument with spaces' escaped\ argument`
	for _, marked := range []bool{false, true} {
		command := base
		if marked {
			command += "\t" + selector
		}
		config := ownedUnikraftFixture(t, command+app, 32768)
		config.ProtectedShared, config.WorkloadVmbusNoRp = true, true
		config.MediateGCS, config.Interactive = true, true
		cfg, err := loadOwnedUnikraft(config)
		if err != nil || cfg.Protected != marked {
			t.Fatalf("plain boot prefix selected wrong owner: %+v, %v", cfg, err)
		}
	}
}

// TestProtectedSharedOwnedUnikraftBackingAdmission leaves the owner unsealable
// when host time is absent, initialization is incomplete, or native progress
// is unknown. A guest readiness result alone cannot create a sealed owner.
func TestProtectedSharedOwnedUnikraftBackingAdmission(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	config := workloadVmbusNoRpConfigFixture()
	p := &protectedPair{
		config: config, unikraft: &UnikraftConfig{Protected: true},
		unikraftControl: &diodecontrol.Client{},
		pair:            &Pair{unikraftConsole: &ownedUnikraftConsole{done: make(chan struct{})}},
		ctx:             ctx, cancel: cancel, startupParent: ctx,
		backing: &ProtectedBacking{size: config.SharedMemoryBytes, pages: config.SharedMemoryBytes / protectedPageBytes},
	}
	p.timesync = &pairTimesync{pair: p, connected: make(chan struct{}), providerReady: true}
	if err := p.seal(ctx, -1, 0); err == nil || !strings.Contains(err.Error(), "pipe is not connected") || p.admissionAttempt {
		t.Fatalf("admission dispatched before native pipe readiness: %v", err)
	}
	close(p.timesync.connected)
	if err := p.seal(ctx, -1, 0); err == nil || !strings.Contains(err.Error(), "complete initialized backing") || p.admissionAttempt {
		t.Fatalf("admission dispatched without native initialization: %v", err)
	}
	receipt := &hcsschema.ProtectedSharedRegionInfo{
		Version: 2, LeaseId: 7, PageCount: 8192, InitializedPages: 8192, Prepared: true, Installed: true,
	}
	if err := p.backing.ObserveStartup(receipt); err != nil {
		t.Fatal(err)
	}
	p.backing.MarkUnknown()
	if err := p.seal(ctx, -1, 0); err == nil || !strings.Contains(err.Error(), "unknown progress") || p.admissionSealed {
		t.Fatalf("uncertain native state became an admission seal: %v", err)
	}
}

func TestOwnedUnikraftIndependentWorkloadResources(t *testing.T) {
	config := ownedUnikraftFixture(t, ownedUnikraftParameters()+" --", 32768)
	for _, resources := range [][]VMResources{
		nil,
		{{ProcessorCount: 1, MemoryMB: 130}, {ProcessorCount: 1, MemoryMB: 4096}},
		{{ProcessorCount: 1, MemoryMB: 130}, {ProcessorCount: 2, MemoryMB: 8192}},
		{{ProcessorCount: 1, MemoryMB: 130}, {ProcessorCount: 8, MemoryMB: 4096}},
	} {
		config.VMResources = resources
		cfg, err := loadOwnedUnikraft(config)
		if err != nil {
			t.Fatal(err)
		}
		base := testOptions()
		base.ProcessorCount, base.MemorySizeInMB = 4, 2048
		workload, diode, err := pairOptions(base, config, "group", &Section{HCSName: "owned", Size: 32 << 20})
		if err != nil {
			t.Fatal(err)
		}
		expected := VMResources{ProcessorCount: base.ProcessorCount, MemoryMB: base.MemorySizeInMB}
		if resources != nil {
			expected = resources[1]
		}
		if err := configureOwnedUnikraft(workload, diode, config, cfg, "group", ""); err != nil {
			t.Fatal(err)
		}
		if workload.ProcessorCount != expected.ProcessorCount || workload.MemorySizeInMB != expected.MemoryMB ||
			diode.ProcessorCount != 1 || diode.MemorySizeInMB != 130 ||
			base.ProcessorCount != 4 || base.MemorySizeInMB != 2048 {
			t.Fatal("Unikraft image capability changed or constrained independent workload resources")
		}
	}
	for _, resource := range []VMResources{
		{ProcessorCount: 2, MemoryMB: 130},
		{ProcessorCount: 1, MemoryMB: 128},
		{ProcessorCount: 1, MemoryMB: 132},
	} {
		config.VMResources = []VMResources{resource, {ProcessorCount: 8, MemoryMB: 4096}}
		if _, err := loadOwnedUnikraft(config); err == nil || !strings.Contains(err.Error(), "image capability") {
			t.Fatalf("incompatible image allocation accepted: %+v %v", resource, err)
		}
		workload, diode, err := pairOptions(testOptions(), config, "group", &Section{HCSName: "owned", Size: 32 << 20})
		if err != nil {
			t.Fatal(err)
		}
		cfg := &UnikraftConfig{MemoryMB: 128}
		if err := configureOwnedUnikraft(workload, diode, config, cfg, "group", ""); err == nil {
			t.Fatal("programmatic native configuration silently discarded incompatible resources")
		}
	}
}

func TestOwnedUnikraftRejectsWrongBootGeometry(t *testing.T) {
	parameters := ownedUnikraftParameters()
	for name, command := range map[string]string{
		"root-not-zero":   strings.Replace(parameters, "0:0:ro", "3:0:ro", 1),
		"root-writable":   strings.Replace(parameters, "0:0:ro", "0:0:rw", 1),
		"extra-boot-disk": strings.Replace(parameters, "0:0:ro", "0:0:ro,1:1:ro", 1),
		"controller":      strings.Replace(parameters, guestrequest.ScsiControllerGuids[0], guestrequest.ScsiControllerGuids[1], 1),
		"no-network":      strings.Split(parameters, " libukbus_vmbus.uplink_device=")[0],
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := loadOwnedUnikraft(ownedUnikraftFixture(t, command+" --", 32768)); err == nil {
				t.Fatal("accepted firmware incompatible with the native owned pair")
			}
		})
	}
	if _, err := loadOwnedUnikraft(ownedUnikraftFixture(t, parameters+" --", 24576)); err == nil {
		t.Fatal("silently changed the deferred 128 MiB memory configuration")
	}
	config := ownedUnikraftFixture(t, parameters+" --", 32768)
	if err := os.Remove(filepath.Join(config.UnikraftPackage, "guest.vmgs")); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOwnedUnikraft(config); err == nil {
		t.Fatal("accepted a missing firmware image")
	}
}

func TestOwnedUnikraftSelectionIsExplicitAndRejectsRelayFallback(t *testing.T) {
	config := ownedUnikraftFixture(t, ownedUnikraftParameters()+" --", 32768)
	for _, change := range []func(*Config){
		func(c *Config) { c.UnikraftPackage = "relative" },
		func(c *Config) { c.SharedMemoryBytes = 16 << 20 },
	} {
		invalid := *config
		change(&invalid)
		data, err := json.Marshal(&invalid)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := decodeConfig(strings.NewReader(string(data))); err == nil {
			t.Fatal("accepted ambiguous native provider or silent direct-GCS fallback")
		}
	}
	data, _ := json.Marshal(config)
	decoded, err := decodeConfig(strings.NewReader(string(data)))
	if err != nil || !reflect.DeepEqual(config, decoded) {
		t.Fatalf("native provider selection did not round-trip: %+v, %v", decoded, err)
	}
	cfg, err := loadOwnedUnikraft(config)
	if err != nil {
		t.Fatal(err)
	}
	config.MediateGCS = true
	if _, err := loadOwnedUnikraft(config); err == nil {
		t.Fatal("accepted mediation with direct-mode firmware")
	}
	for _, change := range []func(*uvm.OptionsLCOW){
		func(o *uvm.OptionsLCOW) { hcl := true; o.HclEnabled = &hcl },
		func(o *uvm.OptionsLCOW) { o.Appliance = &uvm.LCOWApplianceOptions{} },
	} {
		base := testOptions()
		base.ProcessorCount = 1
		change(base)
		workload, diode, err := pairOptions(base, config, "group", &Section{HCSName: "owned", Size: 32 << 20})
		if err != nil {
			t.Fatal(err)
		}
		if err := configureOwnedUnikraft(workload, diode, config, cfg, "group", ""); err == nil {
			t.Fatal("accepted incompatible workload boot options")
		}
	}
}

func TestOwnedUnikraftMediatedFirmwareSelection(t *testing.T) {
	config := ownedUnikraftFixture(t, ownedUnikraftParameters()+" libukbus_vmbus.gcs_relay=1 --", 32768)
	if _, err := loadOwnedUnikraft(config); err == nil {
		t.Fatal("accepted relay firmware with a direct workload GCS route")
	}
	config.MediateGCS = true
	cfg, err := loadOwnedUnikraft(config)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.GCSRelay || !cfg.LiveStorage {
		t.Fatal("lost authored native services")
	}
	var output strings.Builder
	ready := make(chan time.Time, 1)
	err = CaptureUnikraftConsole(strings.NewReader("diode-gcs: session failed: -104; no fallback\n"),
		&output, ready, "halt")
	if err == nil || !strings.Contains(err.Error(), "management relay failed") {
		t.Fatalf("native relay failure did not reach provider supervision: %v", err)
	}
	detail := "diode-gcs: IO port 1610612738 root->workload failed: -107; buffered=0 eof=1 fin=0"
	err = CaptureUnikraftConsole(strings.NewReader(detail+"\ndiode-gcs: session failed: -107; no fallback\n"),
		&output, ready, "halt")
	if err == nil || !strings.Contains(err.Error(), detail) {
		t.Fatalf("native stream failure details were lost: %v", err)
	}
}

func TestOwnedProviderCleanupRetainsCause(t *testing.T) {
	cause := errors.New("native control lost")
	cleanupErr := errors.New("workload close failed")
	var calls []string
	pair := &Pair{
		done:           make(chan struct{}),
		workloadCloser: closeFunc(func() error { calls = append(calls, "workload"); return cleanupErr }),
		diodeCloser:    closeFunc(func() error { calls = append(calls, "diode"); return nil }),
		uplinkCleanup:  func() error { calls = append(calls, "uplink"); return nil },
		sectionCloser:  closeFunc(func() error { calls = append(calls, "section"); return nil }),
	}
	if err := pair.close(cause); !errors.Is(err, cause) || !errors.Is(err, cleanupErr) {
		t.Fatalf("provider or cleanup failure was lost: %v", err)
	}
	if err := pair.Close(); !errors.Is(err, cause) {
		t.Fatalf("owner could not observe the original provider failure: %v", err)
	}
	if !reflect.DeepEqual(calls, []string{"workload", "diode", "uplink", "section"}) {
		t.Fatalf("native failure cleanup broke consumer-before-provider ownership: %v", calls)
	}
	select {
	case <-pair.done:
	default:
		t.Fatal("pair shutdown did not stop its watchers")
	}
}

func TestOwnedUnikraftConsoleCloseCancelsPrebootAccept(t *testing.T) {
	id, err := guid.NewV4()
	if err != nil {
		t.Fatal(err)
	}
	console, err := newOwnedUnikraftConsole(`\\.\pipe\hcsshim-unikraft-test-`+id.String(), t.TempDir(), "halt", false)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := console.waitReady(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("console ignored startup cancellation: %v", err)
	}
	closed := make(chan error, 1)
	go func() { closed <- console.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatalf("normal preboot cancellation failed: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("console accept survived pair shutdown")
	}
}

func TestOwnedUnikraftConsoleCapturesAndCancelsReader(t *testing.T) {
	id, err := guid.NewV4()
	if err != nil {
		t.Fatal(err)
	}
	pipe, directory := `\\.\pipe\hcsshim-unikraft-test-`+id.String(), t.TempDir()
	console, err := newOwnedUnikraftConsole(pipe, directory, "halt", false)
	if err != nil {
		t.Fatal(err)
	}
	defer console.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := winio.DialPipeContext(ctx, pipe)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	early := "hyperv: isolation type 2 (SNP), paravisor absent\n"
	markers := "vmbus: all offers delivered\nvmbus: idle=halt\nsibling: provider ready protocol=4;\n"
	if _, err := io.WriteString(conn, early); err != nil {
		t.Fatal(err)
	}
	// A persisted SNP marker proves execution only; it cannot open the gate.
	select {
	case <-console.boot:
	case <-ctx.Done():
		t.Fatal("no early guest execution evidence")
	}
	select {
	case <-console.ready:
		t.Fatal("early guest output was incorrectly accepted as provider readiness")
	default:
	}
	written := make(chan error, 1)
	go func() { _, err := io.WriteString(conn, markers); written <- err }()
	if err := console.waitReady(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	if err := console.Close(); err != nil {
		t.Fatalf("normal active console shutdown failed: %v", err)
	}
	log, err := os.ReadFile(filepath.Join(directory, "unikraft-console.log"))
	if err != nil || string(log) != early+markers {
		t.Fatalf("boot evidence was not persisted: %q, %v", log, err)
	}
}

// TestProtectedSharedOwnedUnikraftConsoleCollision preserves a retained log
// even if it appeared after preflight. Ordinary console startup still truncates.
func TestProtectedSharedOwnedUnikraftConsoleCollision(t *testing.T) {
	id, err := guid.NewV4()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "unikraft-console.log")
	pipe := `\\.\pipe\hcsshim-unikraft-test-` + id.String()
	const retained = "evidence from another attempt\n"
	if err := os.WriteFile(path, []byte(retained), 0600); err != nil {
		t.Fatal(err)
	}
	console, err := newOwnedUnikraftConsole(pipe, dir, "halt", true)
	if console != nil {
		_ = console.Close()
	}
	if console != nil || !errors.Is(err, os.ErrExist) {
		t.Fatalf("exclusive console did not fail on collision: %v", err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != retained {
		t.Fatalf("exclusive console changed retained bytes: %q, %v", data, err)
	}
	console, err = newOwnedUnikraftConsole(pipe, dir, "halt", false)
	if err != nil {
		t.Fatalf("collision leaked the pipe or changed ordinary open: %v", err)
	}
	if err := console.Close(); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(path); err != nil || len(data) != 0 {
		t.Fatalf("ordinary console did not truncate: %q, %v", data, err)
	}
}

// TestProtectedSharedOwnedUnikraftRoot checks that preflight needs the same
// verified workload template, but the appliance attaches a distinct copy
// before workload Create. Neither source nor the workload copy is overwritten.
func TestProtectedSharedOwnedUnikraftRoot(t *testing.T) {
	config := ownedUnikraftFixture(t, ownedUnikraftParameters()+" libukbus_vmbus.gcs_relay=1 --", 32768)
	config.ProtectedShared, config.MediateGCS, config.Interactive, config.WorkloadVmbusNoRp = true, true, true, true
	config.RunID = "root-fixture"
	config.CleanupReceiptPath = filepath.Join(t.TempDir(), "protected-cleanup-result.json")
	base := testOptions()
	base.BundleDirectory, base.BootFilesPath = t.TempDir(), t.TempDir()
	hcl := false
	base.HclEnabled = &hcl
	base.AllowOvercommit, base.EnableDeferredCommit = false, false
	base.PreferredRootFSType = uvm.PreferredRootFSTypeNA
	workload, diode, err := commonPairOptions(base, config, "group")
	if err != nil {
		t.Fatal(err)
	}
	native, err := loadOwnedUnikraft(config)
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(diode.BundleDirectory, protectedUnikraftRootName)
	if err := configureOwnedUnikraft(workload, diode, config, native, "group", root); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	source := filepath.Join(workload.BootFilesPath, workload.DmVerityRootFsVhd)
	workloadCopy := filepath.Join(workload.BundleDirectory, vmutils.DefaultDmVerityRootfsVhd)
	for path, content := range map[string]string{
		source: "verified", workloadCopy: "workload",
		filepath.Join(workload.BootFilesPath, workload.GuestStateFilePath): "workload vmgs",
	} {
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := preflightProtectedPair(ctx, config, workload, diode); err != nil {
		t.Fatalf("valid appliance preflight depends on Linux diode inputs: %v", err)
	}
	if err := os.Mkdir(diode.BundleDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	if err := stageProtectedUnikraftRoot(ctx, workload, diode); err != nil {
		t.Fatal(err)
	}
	if err := stageProtectedUnikraftRoot(ctx, workload, diode); err == nil {
		t.Fatal("permanent appliance root could be overwritten")
	}
	attachment := diode.Appliance.SCSI[guestrequest.ScsiControllerGuids[0]].Attachments["0"]
	if attachment.Path != root || !attachment.ReadOnly {
		t.Fatalf("wrong permanent root attachment: %+v", attachment)
	}
	for path, want := range map[string]string{source: "verified", workloadCopy: "workload", root: "verified"} {
		if data, err := os.ReadFile(path); err != nil || string(data) != want {
			t.Fatalf("boot input %s: got %q (%v), want %q", path, data, err, want)
		}
	}
}

// TestProtectedSharedOwnedUnikraftProbe exercises the real startup sequencing
// with modeled native results and the existing console gate. Partial startup,
// invalid receipts and timeout/cancellation stop forward work; neither Start
// result can publish a sandbox.
func TestProtectedSharedOwnedUnikraftProbe(t *testing.T) {
	injected := errors.New("fixture failure")
	for _, tc := range []struct {
		name string
		stop string
		want error
	}{
		{"partial-prepare", "diode_prepare", injected},
		{"partial-create", "diode_create", injected},
		{"bad-receipt", "diode_start_and_storage_handshake", nil},
		{"storage-handshake", "diode_start_and_storage_handshake", injected},
		{"workload-create", "workload_create", injected},
		{"relay-setup", "workload_gcs_relay", injected},
		{"readiness-timeout", "provider_readiness", context.DeadlineExceeded},
		{"canceled-after-ready", "workload_start_not_dispatched", context.Canceled},
		{"start-failure", "workload_start_result", injected},
		{"bring-up-only", "workload_start_result", errProtectedUnikraftBringUpOnly},
	} {
		// Isolate each attempt's lease, phase history and cancellation.
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			backing := &ProtectedBacking{size: 32 << 20, pages: 8192}
			// Model an operation failure without modeling native ownership.
			failAt := func(phase string) error {
				if tc.stop == phase && tc.want == injected {
					return injected
				}
				return nil
			}
			console := &ownedUnikraftConsole{ready: make(chan time.Time, 1), done: make(chan struct{})}
			started := false
			steps := protectedUnikraftSteps{
				// Pre-create and relay failures may leave partial host resources.
				prepare:     func(context.Context) error { return failAt("diode_prepare") },
				createDiode: func(context.Context) error { return failAt("diode_create") },
				// Import is based on the real receipt validation, not a phase flag.
				startDiode: func(context.Context) error {
					receipt := &hcsschema.ProtectedSharedRegionInfo{
						Version: 2, LeaseId: 7, PageCount: 8192, InitializedPages: 8192, Prepared: true, Installed: true,
					}
					receipt.Installed = tc.name != "bad-receipt"
					if err := backing.ObserveStartup(receipt); err != nil {
						return err
					}
					return failAt("diode_start_and_storage_handshake")
				},
				// Check the owner issues Import with the observed lease only.
				createWorkload: func(context.Context) error {
					r, err := backing.Region(hcsschema.ProtectedSharedBackingImport)
					if err != nil || r.ProtectedSharedLeaseId != 7 {
						t.Fatalf("Import dispatched without validated lease: %+v %v", r, err)
					}
					return failAt("workload_create")
				},
				configureRelay: func(context.Context) error { return failAt("workload_gcs_relay") },
				// A timeout leaves the real gate unsatisfied; other cases have all markers.
				waitReady: func(ctx context.Context) error {
					if tc.name == "readiness-timeout" {
						ctx, cancel := context.WithDeadline(ctx, time.Now().Add(-time.Second))
						defer cancel()
						return console.waitReady(ctx)
					}
					console.ready <- time.Now()
					return console.waitReady(ctx)
				},
				// Dispatch is separate from the Start result.
				startWorkload: func(context.Context) protectedStartOutcome {
					started = true
					return protectedStartOutcome{called: true, err: failAt("workload_start_result")}
				},
			}
			var phases []string
			// Cancel after a successful gate to exercise the Start dispatch boundary.
			err := steps.run(ctx, func(phase string, _ error) error {
				phases = append(phases, phase)
				if tc.name == "canceled-after-ready" && phase == "provider_readiness" {
					cancel()
				}
				return nil
			})
			if err == nil || tc.want != nil && !errors.Is(err, tc.want) ||
				tc.name == "bad-receipt" && !strings.Contains(err.Error(), "installation receipt") {
				t.Fatalf("wrong probe result: %v", err)
			}
			all := []string{"diode_prepare", "diode_create", "diode_start_and_storage_handshake",
				"workload_create", "workload_gcs_relay", "provider_readiness"}
			if tc.stop == "workload_start_not_dispatched" || tc.stop == "workload_start_result" {
				if !reflect.DeepEqual(phases, append(all, tc.stop)) || started != (tc.stop == "workload_start_result") {
					t.Fatalf("out-of-order or premature dispatch: %v start=%t", phases, started)
				}
				return
			}
			for i, phase := range all {
				if phase == tc.stop {
					if !reflect.DeepEqual(phases, all[:i+1]) || started {
						t.Fatalf("out-of-order or premature dispatch: %v start=%t", phases, started)
					}
					break
				}
			}
		})
	}
}

// TestProtectedSharedOwnedUnikraftHandoff checks phase order and propagation of
// failures at the existing startup seams. The timesync fixture exercises the
// actual pre- and post-Start decisions separately from native VM operations.
func TestProtectedSharedOwnedUnikraftHandoff(t *testing.T) {
	phases := []string{"diode_prepare", "diode_create", "diode_listeners",
		"diode_native_start", "workload_create", "workload_gcs_relay",
		"workload_start_result", "guest_storage_and_service_readiness", "handoff"}
	for _, fail := range append(append([]string{}, phases...), "") {
		failure := errors.New("fixture phase failed")
		var got []string
		// Supply each existing callback with the same per-phase error source.
		step := func(phase string) func(context.Context) error {
			// A failure is observed only when the owner reaches this phase.
			return func(context.Context) error {
				if phase == fail {
					return failure
				}
				return nil
			}
		}
		steps := protectedUnikraftSteps{
			prepare: step(phases[0]), createDiode: step(phases[1]), armListeners: step(phases[2]),
			startDiode: step(phases[3]), createWorkload: step(phases[4]), configureRelay: step(phases[5]),
			waitReady: step(phases[7]), handoff: step(phases[8]),
			// Model successful native dispatch independently of final handoff.
			startWorkload: func(ctx context.Context) protectedStartOutcome {
				return protectedStartOutcome{called: true, err: step(phases[6])(ctx)}
			},
		}
		// Record only phases actually attempted by the owner sequence.
		err := steps.run(context.Background(), func(phase string, _ error) error {
			got = append(got, phase)
			return nil
		})
		if fail != "" {
			if !errors.Is(err, failure) || len(got) == 0 || got[len(got)-1] != fail || !reflect.DeepEqual(got, phases[:len(got)]) {
				t.Fatalf("failed %s, advanced or misclassified: %v, %v", fail, got, err)
			}
		} else if err != nil || !reflect.DeepEqual(got, phases) {
			t.Fatalf("full setup did not hand off: %v, %v", got, err)
		}
	}
}

// TestProtectedSharedOwnedUnikraftNativeOfferBarrier models the native barrier:
// only both Starts make the diode descriptor and storage handshake available.
// The actual runner must import the observed lease and wire the listeners first,
// then require native evidence and production service predicates before handoff.
func TestProtectedSharedOwnedUnikraftNativeOfferBarrier(t *testing.T) {
	const local = diodecontrol.GCSListener | diodecontrol.GCSRoot |
		diodecontrol.LogListener | diodecontrol.LogRoot | diodecontrol.AttestReady |
		diodecontrol.TimeRegistered | diodecontrol.TimeRoot
	const joined = local | diodecontrol.GCSPeer | diodecontrol.LogPeer | diodecontrol.TimePeer
	for _, scenario := range []string{"ready", "missing-bootstrap", "wrong-import", "canceled", "missing-peer", "seal-rejected"} {
		t.Run(scenario, func(t *testing.T) {
			owner, cancelOwner := context.WithCancelCause(context.Background())
			defer cancelOwner(nil)
			ctx, cancel := context.WithTimeout(owner, 2*time.Second)
			defer cancel()
			config := workloadVmbusNoRpConfigFixture()
			config.CleanupReceiptPath = filepath.Join(t.TempDir(), "protected-cleanup-result.json")
			file, err := os.Create(filepath.Join(filepath.Dir(config.CleanupReceiptPath), protectedPairLogName))
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			_, stopWatch := context.WithCancel(context.Background())
			defer stopWatch()
			pair := &Pair{done: make(chan struct{})}
			var flags atomic.Uint32
			p := &protectedPair{
				config: config, log: file, pair: pair, ctx: owner, cancel: cancelOwner, stopWatch: stopWatch,
				unikraft: &UnikraftConfig{Protected: true}, unikraftControl: unikraftStatusFixture(t, ctx, &flags),
				backing:  &ProtectedBacking{size: 32 << 20, pages: 8192},
				diode:    protectedVMAttempt{options: testOptions()},
				workload: protectedVMAttempt{options: testOptions()},
			}
			pair.protected = p
			p.timesync = &pairTimesync{pair: p, connected: make(chan struct{}), rootConnected: make(chan struct{})}
			offer := make(chan struct{})
			var armed, diodeStarted, imported, attached, workloadStarted, storageReady, sealCalled, handedOff bool
			failure := errors.New("fixture could not seal backing admission")
			stopped := errors.New("fixture canceled after native dispatch")
			valid := hcsschema.ProtectedSharedRegionInfo{
				Version: 2, LeaseId: 7, PageCount: 8192, InitializedPages: 8192, Prepared: true, Installed: true,
			}
			steps := protectedUnikraftSteps{
				// Preboot storage preparation is not the boot export handshake.
				prepare: func(context.Context) error { return nil },
				// Retain the fact that native Create was dispatched; the fake
				// intentionally cannot supply a VM handle to native cleanup.
				createDiode: func(context.Context) error {
					p.diode.createAttempt = true
					p.backing.MarkCreateAttempt()
					return nil
				},
				// Arm the host endpoints without claiming a guest connection.
				armListeners: func(context.Context) error { armed = true; return nil },
				// Reflect a completed native Start, with an independent receipt.
				startDiode: func(context.Context) error {
					if !armed {
						return errors.New("diode started before host listener bind")
					}
					diodeStarted = true
					if scenario == "missing-bootstrap" {
						return p.backing.ObserveStartup(nil)
					}
					return p.backing.ObserveStartup(&valid)
				},
				// Exercise the real lease rule rather than permitting Import
				// based on native Start return or an offer/guest marker alone.
				createWorkload: func(context.Context) error {
					region, err := p.backing.Region(hcsschema.ProtectedSharedBackingImport)
					if err != nil {
						return err
					}
					if region.ProtectedSharedLeaseId != valid.LeaseId {
						return errors.New("Import used the wrong bootstrap lease")
					}
					p.workload.createAttempt = true
					imported = true
					return nil
				},
				// Transfer the previously armed host listeners before dispatch.
				configureRelay: func(context.Context) error {
					attached = imported && armed
					return nil
				},
				// Both successful native worker Starts release the diode
				// offer; the workload receipt remains a separate host gate.
				startWorkload: func(context.Context) protectedStartOutcome {
					if !diodeStarted || !attached || storageReady || flags.Load() != 0 {
						return protectedStartOutcome{err: errors.New("invalid listener or native start order")}
					}
					workloadStarted = true
					close(offer)
					receipt := valid
					if scenario == "wrong-import" {
						receipt.LeaseId++
					}
					if scenario == "canceled" {
						p.stop(stopped)
					}
					return protectedStartOutcome{called: true, err: p.backing.ObserveStartup(&receipt)}
				},
				// Model only offer delivery and primitive connections. Keep
				// production status parsing and the guest/pipe readiness gates.
				waitReady: func(ctx context.Context) error {
					select {
					case <-ctx.Done():
						return context.Cause(ctx)
					case <-offer:
					}
					storageReady = true
					flags.Store(joined)
					if scenario == "missing-peer" {
						flags.Store(local)
					}
					close(p.timesync.rootConnected)
					close(p.timesync.connected)
					return p.waitUnikraftWorkloadServices(ctx)
				},
				// Substitute the terminal native admission result, not an
				// earlier readiness decision. A denied seal cannot hand off.
				handoff: func(context.Context) error {
					if !storageReady || !p.timesync.providerReady {
						return errors.New("handoff preceded guest readiness")
					}
					sealCalled = true
					if scenario == "seal-rejected" {
						return failure
					}
					handedOff = true
					return nil
				},
			}
			// Phase diagnostics may not authorize any native transition.
			err = steps.run(ctx, func(string, error) error { return nil })
			switch scenario {
			case "ready":
				if err != nil || !handedOff || !sealCalled {
					t.Fatalf("both native Starts did not unlock the offer and handoff: %v", err)
				}
				return
			case "missing-bootstrap":
				if err == nil || imported || workloadStarted {
					t.Fatalf("missing bootstrap evidence admitted Import: %v", err)
				}
			case "wrong-import":
				if err == nil || !workloadStarted || storageReady {
					t.Fatalf("mismatched import receipt advanced after native Start: %v", err)
				}
			case "canceled":
				if !errors.Is(err, stopped) || !workloadStarted || storageReady {
					t.Fatalf("canceled owner advanced after native Start: %v", err)
				}
			case "missing-peer":
				if !errors.Is(err, context.DeadlineExceeded) || !storageReady || sealCalled {
					t.Fatalf("missing peer evidence admitted native sealing: %v", err)
				}
			case "seal-rejected":
				if !errors.Is(err, failure) || !sealCalled {
					t.Fatalf("native admission rejection did not reach the owner: %v", err)
				}
			}
			if handedOff {
				t.Fatal("returned a live owner after failed startup")
			}
			// Missing native handles model an unobservable attempted Create.
			// The production cleanup decision must retain ownership rather than
			// mint a release receipt from guest readiness or test observations.
			if err := pair.close(err); err == nil || !strings.Contains(err.Error(), "native cleanup incomplete") {
				t.Fatalf("unobservable native cleanup returned success: %v", err)
			}
			if _, err := os.Stat(config.CleanupReceiptPath); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("published release without native cleanup evidence: %v", err)
			}
		})
	}
}

// unikraftStatusFixture serves staged protected observations through the real
// management client, retaining its handshake, frame validation and correlation.
func unikraftStatusFixture(t *testing.T, ctx context.Context, flags *atomic.Uint32) *diodecontrol.Client {
	t.Helper()
	host, guest := net.Pipe()
	t.Cleanup(func() { _ = host.Close(); _ = guest.Close() })
	// Serve only the boot capability and protected status operations used here.
	go func() {
		defer guest.Close()
		for {
			request, err := diodecontrol.ReadFrame(guest)
			if err != nil {
				return
			}
			var body []byte
			switch {
			case request.Header.Service == diodecontrol.Storage && request.Header.Operation == diodecontrol.Capabilities:
				body = make([]byte, diodecontrol.CapabilitiesSize)
				binary.LittleEndian.PutUint16(body[2:], diodecontrol.MaxExports)
				binary.LittleEndian.PutUint16(body[4:], 1)
				binary.LittleEndian.PutUint16(body[6:], diodecontrol.ExportSize)
				binary.LittleEndian.PutUint32(body[8:], diodecontrol.StorageOperations)
				binary.LittleEndian.PutUint32(body[12:], 512)
			case request.Header.Service == diodecontrol.Protected && request.Header.Operation == diodecontrol.ServiceStatus:
				body = make([]byte, diodecontrol.ProtectedStatusSize)
				binary.LittleEndian.PutUint16(body, diodecontrol.ProtectedVersion)
				binary.LittleEndian.PutUint32(body[4:], flags.Load())
			default:
				return
			}
			header := request.Header
			header.Flags, header.Session, header.Length = diodecontrol.Response, 77, uint32(diodecontrol.HeaderSize+len(body))
			reply, err := (diodecontrol.Frame{Header: header, Body: body}).MarshalBinary()
			if err != nil {
				return
			}
			if _, err := guest.Write(reply); err != nil {
				return
			}
		}
	}()
	client, err := diodecontrol.NewClient(ctx, host)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

// TestProtectedSharedOwnedUnikraftTimesync requires both post-Start observations
// and a Windows message pipe. The relay
// still carries the C fixture's negotiation after setup returns. Only owner
// cancellation or transport loss stops the established pumps.
func TestProtectedSharedOwnedUnikraftTimesync(t *testing.T) {
	// Report local observations independently of the production readiness mask.
	const local = diodecontrol.GCSListener | diodecontrol.GCSRoot |
		diodecontrol.LogListener | diodecontrol.LogRoot | diodecontrol.AttestReady |
		diodecontrol.TimeRegistered | diodecontrol.TimeRoot
	const complete = local | diodecontrol.GCSPeer | diodecontrol.LogPeer | diodecontrol.TimePeer
	for _, scenario := range []struct {
		name        string
		missingPeer uint32
	}{
		{name: "missing-pipe"},
		{name: "missing-gcs-peer", missingPeer: diodecontrol.GCSPeer},
		{name: "missing-log-peer", missingPeer: diodecontrol.LogPeer},
		{name: "missing-time-peer", missingPeer: diodecontrol.TimePeer},
		{name: "bad-response"},
		{name: "native-pipe"},
		{name: "owner-cancel"},
	} {
		// Use independent streams and owner lifetime for each outcome.
		t.Run(scenario.name, func(t *testing.T) {
			ctx, stop := context.WithCancelCause(context.Background())
			setup, finishSetup := context.WithTimeout(ctx, 5*time.Second)
			defer finishSetup()
			id, err := guid.NewV4()
			if err != nil {
				t.Fatal(err)
			}
			pair := &Pair{done: make(chan struct{})}
			var flags atomic.Uint32
			flags.Store(local)
			p := &protectedPair{
				pair: pair, ctx: ctx, cancel: stop, config: workloadVmbusNoRpConfigFixture(),
				unikraftControl: unikraftStatusFixture(t, setup, &flags),
			}
			p.log, err = os.Create(filepath.Join(t.TempDir(), protectedPairLogName))
			if err != nil {
				t.Fatal(err)
			}
			defer p.log.Close()
			p.workload.options = testOptions()
			p.workload.options.TimesyncRelayID = &id
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			p.startUnikraftTimesync(setup, listener)
			defer func() {
				p.stop(nil)
				_ = p.timesync.join()
			}()
			peer, err := net.DialTimeout("tcp", listener.Addr().String(), 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			_ = peer.SetDeadline(time.Now().Add(5 * time.Second))
			select {
			case <-p.timesync.rootConnected:
			case <-setup.Done():
				t.Fatalf("appliance socket was not accepted: %v", context.Cause(setup))
			}
			select {
			case <-p.timesync.connected:
				t.Fatal("time pipe connected before workload Start")
			default:
			}
			// Start admits native pipe acquisition, not post-Start readiness.
			close(p.timesync.startPipe)
			if scenario.name == "missing-pipe" {
				flags.Store(complete)
				wait, cancel := context.WithTimeout(setup, 250*time.Millisecond)
				defer cancel()
				if err := p.waitUnikraftWorkloadServices(wait); !errors.Is(err, context.DeadlineExceeded) || !p.timesync.providerReady {
					t.Fatalf("guest pairs without a native pipe must fail post-Start readiness: %v", err)
				}
				return
			}
			native, err := winio.ListenPipe(`\\.\pipe\hcs-timesync-`+strings.ToLower(id.String()), &winio.PipeConfig{MessageMode: true})
			if err != nil {
				t.Fatal(err)
			}
			defer native.Close()
			// Interrupt the fixture's pipe accept if the bounded setup fails.
			abortAccept := context.AfterFunc(setup, func() { _ = native.Close() })
			producer, err := native.Accept()
			abortAccept()
			if err != nil {
				t.Fatal(err)
			}
			defer producer.Close()
			_ = producer.SetDeadline(time.Now().Add(5 * time.Second))
			select {
			case <-p.timesync.connected:
			case <-setup.Done():
				t.Fatal("native time pipe connection was not published")
			}
			if scenario.missingPeer != 0 {
				flags.Store(complete &^ scenario.missingPeer)
				wait, cancel := context.WithTimeout(setup, 250*time.Millisecond)
				defer cancel()
				if err := p.waitUnikraftWorkloadServices(wait); !errors.Is(err, context.DeadlineExceeded) || p.timesync.providerReady {
					t.Fatalf("native pipe without peer observation %#x must fail post-Start readiness: %v", scenario.missingPeer, err)
				}
				return
			}
			flags.Store(complete)
			if err := p.waitUnikraftWorkloadServices(setup); err != nil {
				t.Fatal(err)
			}
			finishSetup()

			// Both directions must still carry records after setup is canceled.
			request := [36]byte{10: 16, 16: 0xa1, 17: 3, 20: 1, 22: 1, 28: 3, 32: 4}
			if err := timesync.WriteRecord(producer, request[:], timesync.Request); err != nil {
				t.Fatal(err)
			}
			if got, err := timesync.ReadRecord(peer, timesync.Request); err != nil || !bytes.Equal(got, request[:]) {
				t.Fatalf("native negotiation request changed: %x %v", got, err)
			}
			response := request
			response[17] = 5
			if _, err := peer.Write(response[:3]); err != nil {
				t.Fatal(err)
			}
			if _, err := peer.Write(append(response[3:], response[:]...)); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 2; i++ {
				var record [64]byte
				n, err := producer.Read(record[:])
				if err != nil || !bytes.Equal(record[:n], response[:]) {
					t.Fatalf("response %d was not an intact native pipe message: %x %v", i, record[:n], err)
				}
			}
			stopCause := errors.New("fixture owner canceled")
			switch scenario.name {
			case "owner-cancel":
				p.stop(stopCause)
			case "native-pipe":
				_ = producer.Close()
			case "bad-response":
				if _, err := peer.Write(request[:]); err != nil {
					t.Fatal(err)
				}
			}
			// The terminal deadline is independent of the owner whose
			// cancellation we are observing.
			terminal := time.NewTimer(5 * time.Second)
			defer terminal.Stop()
			select {
			case <-ctx.Done():
				if err := context.Cause(ctx); (scenario.name == "owner-cancel" && !errors.Is(err, stopCause)) ||
					(scenario.name != "owner-cancel" && !strings.Contains(err.Error(), "protected timesync")) {
					t.Fatalf("unexpected owner stop cause: %v", err)
				}
			case <-terminal.C:
				t.Fatal("established time relay did not stop")
			}
			// Observe stream closure before housekeeping joins either pump.
			var one [1]byte
			if _, err := peer.Read(one[:]); err != io.EOF {
				t.Fatalf("time relay did not close the guest stream: %v", err)
			}
			if scenario.name != "native-pipe" {
				if _, err := producer.Read(one[:]); err != io.EOF {
					t.Fatalf("time relay did not close the native pipe: %v", err)
				}
			}
		})
	}
}

// TestProtectedSharedOwnedUnikraftUplinkUnwind distinguishes ordinary setup
// errors from unresolved network housekeeping without acquiring HCN resources.
func TestProtectedSharedOwnedUnikraftUplinkUnwind(t *testing.T) {
	if endpoint, release, err := PrepareUnikraftUplink("fixture", nil); endpoint != nil ||
		release != nil || err == nil || errors.Is(err, errUnikraftUplinkIncomplete) {
		t.Fatalf("pre-acquisition failure was reported as uncertain: %v", err)
	}
	setupErr := errors.New("fixture rejected assigned IP")
	unwindErr := errors.New("fixture endpoint deletion failed")
	for _, want := range []error{nil, unwindErr} {
		// Model only the result of releasing already known uplink resources.
		var released bool
		err := unwindUnikraftUplink(setupErr, func() error {
			released = true
			return want
		})
		if !released || !errors.Is(err, setupErr) || errors.Is(err, errUnikraftUplinkIncomplete) != (want != nil) ||
			(want != nil && !errors.Is(err, want)) {
			t.Fatalf("unexpected disposition after unwind %v: %v", want, err)
		}
	}
}

// TestProtectedSharedOwnedUnikraftSealControl verifies that the full diode's
// existing role pipe handles explicit zero without starting a guest shell.
// Missing backing admission still rejects before native partition dispatch.
func TestProtectedSharedOwnedUnikraftSealControl(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	pair := &Pair{unikraft: true, Diode: new(uvm.UtilityVM), Workload: new(uvm.UtilityVM)}
	p := &protectedPair{pair: pair, unikraft: &UnikraftConfig{Protected: true}, ctx: ctx, startupDone: make(chan struct{})}
	diodeOptions := testOptions()
	diodeOptions.ID = "sandbox@vm-diode"
	p.diode = protectedVMAttempt{vm: pair.Diode, options: diodeOptions}
	pair.protected = p
	close(p.startupDone)
	guests := pairShellGuests(pair)
	if len(guests) != 2 || guests[0].vm != pair.Workload || guests[1].name != "diode" || guests[1].vm != nil {
		t.Fatal("full profile did not preserve workload-only guest attach")
	}
	client, server := net.Pipe()
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(4 * time.Second))
	// Drive the existing role-bound handler without an HCS operation.
	go func() {
		defer server.Close()
		servePairShellControl(ctx, nil, "diode", server, true, func(mask uint64) (string, error) {
			return pair.SealPartition("diode", mask)
		})
	}()
	var request [9]byte
	request[0] = partitionSealVersion
	binary.LittleEndian.PutUint64(request[1:], 0)
	if err := writeSealFrame(client, request[:]); err != nil {
		t.Fatal(err)
	}
	result, err := readPartitionSealResult(client, "diode", 0)
	if err != nil || result.Dispatched || result.Outcome != "rejected" || result.VMID != p.diode.options.ID ||
		!strings.Contains(result.Error, "backing admission") {
		t.Fatalf("control did not retain the exact role/VM and reject an unsealed backing: %+v %v", result, err)
	}
}

// TestProtectedSharedOwnedUnikraftEntropy closes the listener on successful
// Create, even if cancellation or a failed relay bind prevents Start. A close
// failure is preserved and leaves the listener owned for a housekeeping retry.
func TestProtectedSharedOwnedUnikraftEntropy(t *testing.T) {
	relayFailure := errors.New("fixture relay bind failed")
	closeFailure := errors.New("fixture entropy close failed")
	for _, tc := range []struct {
		name        string
		wantErr     error
		wantRelay   bool
		wantPending bool
	}{
		{"cancel-after-create", context.Canceled, false, false},
		{"relay-bind-failure", relayFailure, true, false},
		{"entropy-close-failure", closeFailure, false, true},
	} {
		// Isolate each startup's listener and cancellation.
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			p := &protectedPair{}
			listening, relay := false, false
			closes := 0
			// Model only the listener that a successful Create publishes.
			create := func(context.Context) error {
				listening = true
				if tc.wantErr == context.Canceled {
					cancel()
				}
				return nil
			}
			// Verify disable runs even when forward startup is canceled.
			disable := func(ctx context.Context) error {
				closes++
				if !listening || ctx.Err() != nil {
					t.Fatal("entropy close required live startup or reused a closed listener")
				}
				if tc.wantPending && closes == 1 {
					return closeFailure
				}
				listening = false
				return nil
			}
			// Use inert earlier phases to test the actual forward sequence.
			noop := func(context.Context) error { return nil }
			steps := protectedUnikraftSteps{
				prepare: noop, createDiode: noop, startDiode: noop,
				// Invoke the same successful-Create continuation as production.
				createWorkload: func(ctx context.Context) error { return p.createUnikraftWorkload(ctx, create, disable) },
				// A failing bind must see entropy already disabled.
				configureRelay: func(context.Context) error {
					relay = true
					if listening {
						t.Error("relay setup ran with entropy still open")
					}
					return relayFailure
				},
			}
			// No persisted phase diagnostics are needed for this fixture.
			err := steps.run(ctx, func(string, error) error { return nil })
			if !errors.Is(err, tc.wantErr) || relay != tc.wantRelay || listening != tc.wantPending || closes != 1 {
				t.Fatalf("err=%v relay=%t listening=%t close attempts=%d", err, relay, listening, closes)
			}
			if err := p.disableUnikraftEntropy(context.Background()); err != nil || listening || p.probeEntropyClose != nil {
				t.Fatalf("housekeeping leaked the entropy listener: %v", err)
			}
		})
	}
}

// TestProtectedSharedOwnedUnikraftStartAttempt checks the run log while Start
// is blocked before its native callback. An owner attempt must be visible
// then, but cannot claim native installation or a final Start result. A
// blocked attempt writer must not delay cleanup or admit Start after stop.
func TestProtectedSharedOwnedUnikraftStartAttempt(t *testing.T) {
	file, err := os.Create(filepath.Join(t.TempDir(), protectedPairLogName))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	p := &protectedPair{
		unikraft: &UnikraftConfig{}, config: &Config{RunID: "attempt-fixture"},
		workload: protectedVMAttempt{options: testOptions()}, log: file, ctx: context.Background(),
	}
	entered, resume := make(chan struct{}), make(chan struct{})
	defer func() {
		select {
		case <-resume:
		default:
			close(resume)
		}
	}()
	injected := errors.New("fixture Start did not reach native completion")
	// Hold Start before any callback to inspect only the owner's evidence.
	start := func(context.Context, time.Duration, func(context.Context, error) error) error {
		close(entered)
		<-resume
		return injected
	}
	canceled, cancel := context.WithCancel(p.ctx)
	cancel()
	if outcome := p.startWithNativeCompletion(canceled, &p.workload, file, start); outcome.called || !errors.Is(outcome.err, context.Canceled) {
		t.Fatalf("canceled workload attempt was admitted: %+v", outcome)
	}
	if data, err := os.ReadFile(file.Name()); err != nil || len(data) != 0 {
		t.Fatalf("unadmitted attempt wrote evidence: %q, %v", data, err)
	}
	done := make(chan protectedStartOutcome, 1)
	// Dispatch through the real owner's admission checks.
	go func() { done <- p.startWithNativeCompletion(p.ctx, &p.workload, file, start) }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("workload Start was not invoked")
	}
	data, err := os.ReadFile(file.Name())
	text := string(data)
	if err != nil || !strings.Contains(text, "phase=workload_start_attempt run=attempt-fixture vm="+p.workload.options.ID) ||
		strings.Contains(text, "installed=true") || strings.Contains(text, "workload_start_result") {
		t.Fatalf("wrong evidence before native completion: %q, %v", data, err)
	}
	// Release the blocked Start and verify the admitted call keeps its error.
	close(resume)
	select {
	case outcome := <-done:
		if !outcome.called || !errors.Is(outcome.err, injected) {
			t.Fatalf("Start error was not retained: %+v", outcome)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("fixture Start did not return after release")
	}

	// Block only the attempt writer while the real owner makes and publishes
	// its cleanup decision. No HCS VM or backing is needed for this boundary.
	t.Run("blocked-attempt-writer", func(t *testing.T) {
		config := workloadVmbusNoRpConfigFixture()
		config.CleanupReceiptPath = filepath.Join(t.TempDir(), "protected-cleanup-result.json")
		ctx, cancel := context.WithCancelCause(context.Background())
		defer cancel(nil)
		_, stopWatch := context.WithCancel(context.Background())
		defer stopWatch()
		pair := &Pair{done: make(chan struct{})}
		p := &protectedPair{
			pair: pair, config: config, unikraft: &UnikraftConfig{}, ctx: ctx, cancel: cancel,
			stopWatch: stopWatch, startupDone: make(chan struct{}),
			workload: protectedVMAttempt{options: testOptions()}, diode: protectedVMAttempt{options: testOptions()},
		}
		pair.protected = p
		reader, writer := io.Pipe()
		defer reader.Close()
		defer writer.Close()
		dispatched, returned := make(chan struct{}), make(chan error, 1)
		// Any call to Start after stop is a regression, even without HCS.
		start := func(context.Context, time.Duration, func(context.Context, error) error) error {
			close(dispatched)
			return nil
		}
		// Use the real sequencing classification after the blocked attempt.
		go func() {
			defer close(p.startupDone)
			steps := testProtectedUnikraftStartSteps(p, writer, start)
			returned <- steps.run(context.Background(), func(phase string, err error) error {
				if phase == "workload_start_result" || phase == "workload_start_not_dispatched" && err == nil {
					t.Error("blocked and canceled attempt was recorded as a Start result")
				}
				return nil
			})
		}()
		writing := make(chan error, 1)
		// Read one byte to prove Write has entered. It cannot finish until the
		// rest of the line is consumed or the reader is closed.
		go func() {
			var b [1]byte
			_, err := io.ReadFull(reader, b[:])
			writing <- err
		}()
		select {
		case err := <-writing:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("attempt writer was never entered")
		}
		stopErr := errors.New("fixture owner stopped")
		decision := make(chan error, 1)
		// Request the actual owner shutdown while diagnostic I/O is blocked.
		go func() { decision <- pair.close(stopErr) }()
		select {
		case err := <-decision:
			if err != nil {
				t.Fatalf("protected cleanup failed: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("native cleanup waited for the diagnostic writer")
		}
		if data, err := os.ReadFile(config.CleanupReceiptPath); err != nil || !strings.Contains(string(data), `"result":"released"`) {
			t.Fatalf("release receipt missing while the writer was blocked: %q, %v", data, err)
		}
		writeErr := errors.New("fixture attempt log write failed")
		if err := reader.CloseWithError(writeErr); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-returned:
			if !errors.Is(err, stopErr) || !errors.Is(err, writeErr) || !strings.Contains(err.Error(), "workload_start_not_dispatched") {
				t.Fatalf("owner stop cause or diagnostic error was lost: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("startup did not return after the writer resumed")
		}
		select {
		case <-dispatched:
			t.Fatal("workload Start dispatched after protected cleanup")
		default:
		}
	})

	// A diagnostic error must not turn a successful call into a Start failure,
	// or erase the real error when Start fails.
	t.Run("start-result-with-log-failure", func(t *testing.T) {
		writeErr := errors.New("fixture attempt log failed")
		resultLogErr := errors.New("fixture result log failed")
		for _, startErr := range []error{nil, injected} {
			reader, writer := io.Pipe()
			_ = reader.CloseWithError(writeErr)
			// Return the modeled UVM Start outcome without native evidence.
			start := func(context.Context, time.Duration, func(context.Context, error) error) error { return startErr }
			resultLogged := false
			steps := testProtectedUnikraftStartSteps(p, writer, start)
			err := steps.run(p.ctx, func(phase string, result error) error {
				if phase != "workload_start_result" {
					return nil
				}
				resultLogged = true
				if result != startErr {
					t.Errorf("logged Start result %v, want %v", result, startErr)
				}
				return resultLogErr
			})
			_ = writer.Close()
			want := startErr
			if want == nil {
				want = errProtectedUnikraftBringUpOnly
			}
			if !resultLogged || !errors.Is(err, want) || !errors.Is(err, writeErr) || !errors.Is(err, resultLogErr) {
				t.Fatalf("Start outcome or diagnostic failure lost: %v", err)
			}
		}
	})
}

// testProtectedUnikraftStartSteps isolates final Start admission and result
// reporting from earlier phases already exercised by the sequencing fixture.
func testProtectedUnikraftStartSteps(p *protectedPair, writer io.Writer,
	start func(context.Context, time.Duration, func(context.Context, error) error) error,
) protectedUnikraftSteps {
	// Treat each earlier milestone as already satisfied.
	noop := func(context.Context) error { return nil }
	return protectedUnikraftSteps{
		prepare: noop, createDiode: noop, startDiode: noop, createWorkload: noop, configureRelay: noop, waitReady: noop,
		// Use the production dispatch boundary and diagnostic writer.
		startWorkload: func(ctx context.Context) protectedStartOutcome {
			return p.startWithNativeCompletion(ctx, &p.workload, writer, start)
		},
	}
}

// TestProtectedSharedOwnedUnikraftBootCopyCleanup models the housekeeping
// state after release and an appliance Create. It removes only the staged
// root and VMGS, not Linux-named or otherwise unexpected files.
func TestProtectedSharedOwnedUnikraftBootCopyCleanup(t *testing.T) {
	opts := testOptions()
	opts.BundleDirectory = t.TempDir()
	opts.Appliance = &uvm.LCOWApplianceOptions{NativeStorageControl: true}
	for _, name := range []string{opts.GuestStateFilePath, protectedUnikraftRootName, vmutils.DefaultDmVerityRootfsVhd, "unrelated.txt"} {
		if err := os.WriteFile(filepath.Join(opts.BundleDirectory, name), []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	p := &protectedPair{pair: &Pair{}, applianceRootOwned: true, unikraft: &UnikraftConfig{},
		diode: protectedVMAttempt{options: opts, bundleOwned: true, createAttempt: true},
	}
	p.cleanup()
	for _, name := range []string{opts.GuestStateFilePath, protectedUnikraftRootName} {
		if _, err := os.Stat(filepath.Join(opts.BundleDirectory, name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("owned copy %s was not removed: %v", name, err)
		}
	}
	for _, name := range []string{vmutils.DefaultDmVerityRootfsVhd, "unrelated.txt"} {
		if data, err := os.ReadFile(filepath.Join(opts.BundleDirectory, name)); err != nil || string(data) != name {
			t.Errorf("unexpected file %s was not retained: %q, %v", name, data, err)
		}
	}
}

// TestProtectedSharedOwnedUnikraftCleanup uses the real protected close path
// without HCS. Pending housekeeping cannot gate a truthful release but must
// prevent orderly shim exit. An unobservable Create still denies release.
func TestProtectedSharedOwnedUnikraftCleanup(t *testing.T) {
	for _, profile := range []struct{ unobservable, full bool }{
		{false, false}, {true, false}, {false, true}, {true, true},
	} {
		unobservable := profile.unobservable
		dir := t.TempDir()
		base := testOptions()
		base.BundleDirectory = dir
		base.Appliance = &uvm.LCOWApplianceOptions{NativeStorageControl: true}
		root := filepath.Join(dir, protectedUnikraftRootName)
		if unobservable {
			if err := os.WriteFile(root, []byte("staged root"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		config := workloadVmbusNoRpConfigFixture()
		config.CleanupReceiptPath = filepath.Join(dir, "protected-cleanup-result.json")
		ctx, cancel := context.WithCancelCause(context.Background())
		watch, stopWatch := context.WithCancel(context.Background())
		// Keep the modeled console reader open past the native decision.
		consoleDone, housekeeping := make(chan struct{}), make(chan struct{})
		resumeHousekeeping := make(chan struct{})
		defer func() {
			// Always release any waiting cleanup if the fixture fails early.
			select {
			case <-resumeHousekeeping:
			default:
				close(resumeHousekeeping)
			}
		}()
		file, err := os.Create(filepath.Join(dir, "unikraft-console.log"))
		if err != nil {
			t.Fatal(err)
		}
		// Hold drainage independently of cancellation, and signal uplink
		// cleanup only when housekeeping reaches it.
		console := &ownedUnikraftConsole{done: consoleDone, cancel: func() {}, log: file}
		pair := &Pair{done: make(chan struct{}), unikraftConsole: console,
			// Simulate an uplink delete still outstanding after console drainage.
			uplinkCleanup: func() error {
				close(housekeeping)
				<-resumeHousekeeping
				return nil
			}}
		p := &protectedPair{pair: pair, config: config, unikraft: &UnikraftConfig{Protected: profile.full}, applianceRootOwned: unobservable, ctx: ctx, cancel: cancel,
			watchCtx: watch, stopWatch: stopWatch, startupDone: make(chan struct{}),
			diode: protectedVMAttempt{options: base, createAttempt: unobservable, bundleOwned: unobservable}, workload: protectedVMAttempt{options: base},
		}
		pair.protected = p
		if !unobservable {
			if err := registerProtectedPair(p); err != nil {
				t.Fatal(err)
			}
		}
		// Model a control call still keeping startup open. The receipt must
		// not wait for that call or for subsequent console drainage.
		decision := make(chan error, 1)
		go func() { decision <- pair.Close() }()
		select {
		case err := <-decision:
			if (err != nil) != unobservable {
				t.Errorf("unobservable=%t: wrong native cleanup decision: %v", unobservable, err)
			}
		case <-time.After(3 * time.Second):
			close(p.startupDone)
			close(consoleDone)
			t.Fatal("protected close waited for control or console drainage")
		}
		data, err := os.ReadFile(config.CleanupReceiptPath)
		close(p.startupDone)
		close(consoleDone)
		if unobservable {
			if !errors.Is(err, os.ErrNotExist) {
				t.Errorf("unobservable native ownership yielded a receipt: %q, %v", data, err)
			}
			if data, err := os.ReadFile(root); err != nil || string(data) != "staged root" {
				t.Errorf("unobservable native ownership lost the staged root: %q, %v", data, err)
			}
			if err := console.Close(); err != nil {
				t.Fatal(err)
			}
		} else {
			if err != nil || !strings.Contains(string(data), `"result":"released"`) {
				t.Errorf("receipt not published before housekeeping: %s %v", data, err)
			}
			select {
			case <-housekeeping:
			case <-time.After(3 * time.Second):
				t.Fatal("ordinary housekeeping did not reach uplink cleanup after console drainage")
			}
			protectedOwners.Lock()
			_, nativeOwner := protectedOwners.pairs[p]
			blocker := protectedShutdownBlocker()
			protectedOwners.Unlock()
			if nativeOwner {
				t.Error("native ownership remained registered after release")
			}
			if blocker == nil {
				t.Fatal("appliance housekeeping did not retain an orderly shutdown hold")
			}
			if err := PrepareProtectedShutdown(); err == nil || !strings.Contains(err.Error(), "owners still publishing receipts or cleaning up") {
				t.Errorf("orderly shutdown was not refused by appliance housekeeping: %v", err)
			}
			close(resumeHousekeeping)
			// Check the same shutdown guard without committing process-wide
			// shutdown in this fixture.
			deadline := time.Now().Add(3 * time.Second)
			for {
				protectedOwners.Lock()
				blocker = protectedShutdownBlocker()
				protectedOwners.Unlock()
				if blocker == nil {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("orderly shutdown still refused after housekeeping: %v", blocker)
				}
				time.Sleep(10 * time.Millisecond)
			}
		}
	}
}
