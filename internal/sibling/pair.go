//go:build windows

package sibling

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Microsoft/go-winio/pkg/guid"
	"github.com/Microsoft/hcsshim/internal/cpugroup"
	"github.com/Microsoft/hcsshim/internal/diodecontrol"
	hcsschema "github.com/Microsoft/hcsshim/internal/hcs/schema2"
	"github.com/Microsoft/hcsshim/internal/protocol/guestresource"
	"github.com/Microsoft/hcsshim/internal/uvm"
	"github.com/Microsoft/hcsshim/internal/uvm/scsi"
	"github.com/Microsoft/hcsshim/internal/vm/vmutils"
	"golang.org/x/sync/errgroup"
)

// Config is an explicit host-side opt-in; it never names existing HCS systems.
// The workload inherits the sandbox's security/integrity options without alteration.
// Protected masks are optional decimal strings: nil is omitted, not selected zero.
// RunID and CleanupReceiptPath identify the one final S3 cleanup result; early/late
// AHV selection is already encoded in prepared boot inputs, not another shim flag.
// The protected Linux profile acquires interactive endpoints before sealing.
// With ProtectedShared and UnikraftPackage, the shim can return a sandbox only
// if the diode firmware's measured boot command line selects aegis_protected=1.
// Without that parameter, the shim tests whether the workload VM can start;
// even a successful test returns a diagnostic error, not a sandbox.
// PageMetadataOutputPath optionally exports an existing local directory writable
// only to the protected diode; preflight validates the filesystem destination.
// WorkloadVmbusNoRp is an optional, default-off native workload-only request.
// VMResources optionally replaces CPU/memory in [diode, workload] order (or
// [workload] in standalone mode); memory is the HCS allocation in MiB.
type Config struct {
	Version                   int           `json:"version"`
	Standalone                bool          `json:"standalone,omitempty"`
	ModuleDirectory           string        `json:"module_directory,omitempty"`
	SharedMemoryBytes         uint64        `json:"shared_memory_bytes,omitempty"`
	WorkloadGuestStateFile    string        `json:"workload_guest_state_file,omitempty"`
	Interactive               bool          `json:"interactive,omitempty"`
	MediateGCS                bool          `json:"mediate_gcs,omitempty"`
	StorageDirectIO           bool          `json:"storage_direct_io,omitempty"`
	WorkloadVmbusNoRp         bool          `json:"workload_vmbus_no_rp,omitempty"`
	UnikraftPackage           string        `json:"unikraft_package,omitempty"`
	ProtectedShared           bool          `json:"protected_shared,omitempty"`
	DiodePartitionSealMask    *uint64       `json:"diode_partition_seal_mask,omitempty,string"`
	WorkloadPartitionSealMask *uint64       `json:"workload_partition_seal_mask,omitempty,string"`
	RunID                     string        `json:"run_id,omitempty"`
	CleanupReceiptPath        string        `json:"cleanup_receipt_path,omitempty"`
	PageMetadataOutputPath    string        `json:"page_metadata_output_path,omitempty"`
	VMResources               []VMResources `json:"vm_resources,omitempty"`
	PublishedTCPPorts         []uint16      `json:"published_tcp_ports,omitempty"`
	directory                 string
}

func LoadConfig(path string) (*Config, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("sibling pair config path must be absolute")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	config, err := decodeConfig(file)
	if err != nil {
		return nil, err
	}
	config.directory = filepath.Dir(path)
	return config, nil
}

// validatedCopy checks programmatic configs like file inputs, retaining the
// loader-owned directory used to publish per-pair files outside the JSON schema.
func (c *Config) validatedCopy() (*Config, error) {
	if err := c.validateResources(); err != nil {
		return nil, err
	}
	data, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	config, err := decodeConfig(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	config.directory = c.directory
	return config, nil
}

func decodeConfig(reader io.Reader) (*Config, error) {
	limited := &io.LimitedReader{R: reader, N: (64 << 10) + 1}
	decoder := json.NewDecoder(limited)
	var raw json.RawMessage
	if err := decoder.Decode(&raw); err != nil {
		return nil, err
	}
	var extra interface{}
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("sibling pair config contains trailing data")
	}
	if limited.N == 0 {
		return nil, errors.New("sibling pair config exceeds 64 KiB")
	}
	if err := validateConfigMasks(raw); err != nil {
		return nil, err
	}
	decoder = json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var config Config
	if err := decoder.Decode(&config); err != nil {
		return nil, err
	}
	if config.Version != 1 {
		return nil, errors.New("sibling config requires version 1")
	}
	if err := diodecontrol.ValidatePublishedTCPPorts(config.PublishedTCPPorts); err != nil {
		return nil, err
	}
	if config.Standalone {
		if config.ModuleDirectory != "" || config.SharedMemoryBytes != 0 ||
			config.MediateGCS || config.StorageDirectIO || config.UnikraftPackage != "" ||
			config.ProtectedShared || len(config.PublishedTCPPorts) != 0 {
			return nil, errors.New("standalone cannot configure a diode, shared memory, modules, protected_shared or GCS mediation")
		}
	} else if !filepath.IsAbs(config.ModuleDirectory) ||
		config.SharedMemoryBytes < 1<<20 || config.SharedMemoryBytes > 0x7ffff000 ||
		config.SharedMemoryBytes%4096 != 0 {
		return nil, errors.New("sibling pair requires version 1, an absolute module directory and page-aligned shared memory in 1 MiB..2 GiB")
	}
	if (!config.Standalone || config.WorkloadGuestStateFile != "") &&
		(config.WorkloadGuestStateFile == "" || filepath.Base(config.WorkloadGuestStateFile) != config.WorkloadGuestStateFile ||
			strings.ContainsAny(config.WorkloadGuestStateFile, "\\/:\x00") || !strings.EqualFold(filepath.Ext(config.WorkloadGuestStateFile), ".vmgs")) {
		return nil, errors.New("sibling workload guest state must be a VMGS filename under the existing boot files directory")
	}
	if config.UnikraftPackage != "" && (!filepath.IsAbs(config.UnikraftPackage) ||
		config.SharedMemoryBytes != 32<<20) {
		return nil, errors.New("owned Unikraft requires an absolute package path and a 32 MiB section")
	}
	if config.ProtectedShared {
		if config.Standalone || !config.MediateGCS || !config.Interactive || config.SharedMemoryBytes != 32<<20 ||
			config.RunID == "" || len(config.RunID) > 128 ||
			strings.Trim(config.RunID, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_") != "" ||
			!filepath.IsAbs(config.CleanupReceiptPath) || strings.ContainsRune(config.CleanupReceiptPath, '\x00') {
			return nil, errors.New("protected owned pair requires mediated GCS/root, interactive mode, 32 MiB, a simple run ID and an absolute cleanup receipt path")
		}
		if config.UnikraftPackage != "" && (!config.WorkloadVmbusNoRp ||
			config.PageMetadataOutputPath != "" || config.DiodePartitionSealMask != nil || config.WorkloadPartitionSealMask != nil) {
			return nil, errors.New("protected Unikraft requires workload_vmbus_no_rp and does not support page export or startup partition masks")
		}
		if config.WorkloadVmbusNoRp && config.WorkloadPartitionSealMask != nil {
			return nil, errors.New("paired workload partition sealing is selected by measured boot, not a host startup mask")
		}
	} else if config.DiodePartitionSealMask != nil || config.WorkloadPartitionSealMask != nil ||
		config.RunID != "" || config.CleanupReceiptPath != "" {
		return nil, errors.New("partition masks and cleanup receipt identity require protected_shared")
	}
	if config.PageMetadataOutputPath != "" {
		volume := filepath.VolumeName(config.PageMetadataOutputPath)
		if !config.ProtectedShared || !filepath.IsAbs(config.PageMetadataOutputPath) ||
			len(volume) != 2 || volume[1] != ':' ||
			!strings.ContainsAny(volume[:1], "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") ||
			strings.ContainsAny(config.PageMetadataOutputPath[2:], ":\x00") {
			return nil, errors.New("page metadata output requires the protected owned Linux profile and an absolute local drive directory path")
		}
	}
	if config.StorageDirectIO && config.UnikraftPackage != "" {
		return nil, errors.New("storage direct I/O requires a Linux diode")
	}
	if err := validateWorkloadVmbusNoRpConfig(&config); err != nil {
		return nil, err
	}
	if err := config.validateResources(); err != nil {
		return nil, err
	}
	return &config, nil
}

// validateConfigMasks rejects ambiguous mask and native no-RP selection before
// normal strict decoding. Masks require decimal strings; no-RP requires a bool.
func validateConfigMasks(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return errors.New("sibling pair config must be an object")
	}
	seen := make(map[string]bool)
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		name := token.(string)
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return err
		}
		switch {
		case strings.EqualFold(name, "workload_vmbus_no_rp"):
			name = "workload_vmbus_no_rp"
			if seen[name] || (!bytes.Equal(value, []byte("true")) && !bytes.Equal(value, []byte("false"))) {
				return errors.New("workload_vmbus_no_rp must be a single JSON boolean")
			}
			seen[name] = true
			continue
		case strings.EqualFold(name, "diode_partition_seal_mask"):
			name = "diode_partition_seal_mask"
		case strings.EqualFold(name, "workload_partition_seal_mask"):
			name = "workload_partition_seal_mask"
		default:
			continue
		}
		if seen[name] {
			return fmt.Errorf("duplicate partition mask %q", name)
		}
		seen[name] = true
		var text string
		if err := json.Unmarshal(value, &text); err != nil || text == "" ||
			strings.Trim(text, "0123456789") != "" {
			return fmt.Errorf("%s must be an unsigned decimal string, not null or a JSON number", name)
		}
		if _, err := strconv.ParseUint(text, 10, 64); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	return nil
}

// validateWorkloadVmbusNoRpConfig restricts explicit native suppression to the
// protected mediated Linux workload, whether the diode VM runs Linux or Unikraft.
func validateWorkloadVmbusNoRpConfig(config *Config) error {
	if config.WorkloadVmbusNoRp && (config.Standalone || !config.ProtectedShared || !config.MediateGCS ||
		!config.Interactive || config.SharedMemoryBytes != 32<<20) {
		return errors.New("workload_vmbus_no_rp requires a protected mediated interactive owned Linux workload")
	}
	return nil
}

// Pair owns a newly created workload and, unless standalone, its diode and
// shared section. Workload tasks borrow Workload; only the sandbox closes it.
// Protected participant/service loss also requests native shutdown independently
// of workload task cleanup.
type Pair struct {
	Workload        *uvm.UtilityVM
	Diode           *uvm.UtilityVM
	section         *Section
	uplinkCleanup   func() error
	closeOnce       sync.Once
	closeErr        error
	done            chan struct{}
	unikraft        bool
	unikraftConsole *ownedUnikraftConsole
	protected       *protectedPair
	cpuGroups       *cpugroup.Assignments
	// Closers are captured immediately after acquisition so partial startup
	// follows the same consumer-before-provider ownership order.
	workloadCloser    io.Closer
	diodeCloser       io.Closer
	sectionCloser     io.Closer
	interactiveCloser io.Closer
	controlSession    *ControlSession
}

// SealPartition binds a runtime request to this protected owner, never a saved
// HCS ID. Ordinary pairs reject without dispatch; explicit repeats are not cached.
func (p *Pair) SealPartition(role string, mask uint64) (string, error) {
	if !validSealRole(role) || !p.IsProtected() {
		return "", &uvm.PartitionSealError{Err: errors.New("partition seal requires a protected live diode/workload owner")}
	}
	return p.protected.sealPartition(role, mask)
}

// commonPairOptions clones security and role settings without acquiring backing.
// Callers assign either an ordinary section or a real protected capability later.
func commonPairOptions(base *uvm.OptionsLCOW, config *Config, group string) (*uvm.OptionsLCOW, *uvm.OptionsLCOW, error) {
	if config.Standalone {
		return nil, nil, errors.New("standalone does not have pair options")
	}
	if err := validateWorkloadVmbusNoRpConfig(config); err != nil {
		return nil, nil, err
	}
	if err := config.validateResources(); err != nil {
		return nil, nil, err
	}
	if base == nil || base.Options == nil || base.ConfidentialLCOWOptions == nil ||
		base.ConfidentialCommonOptions == nil || !base.UseGuestConnection ||
		!base.SecurityPolicyEnabled || !base.DmVerityMode || base.GuestStateFilePath == "" ||
		base.SCSIControllerCount == 0 || !filepath.IsAbs(base.BundleDirectory) || base.ID == "" ||
		base.SiblingRoot || strings.EqualFold(base.GuestStateFilePath, config.WorkloadGuestStateFile) {
		return nil, nil, errors.New("sibling pair requires GCS, SNP dm-verity boot, a bundle directory and SCSI")
	}
	if len(base.SharedMemoryRegions) != 0 || len(base.SiblingCommunicationEndpoints) != 0 ||
		len(base.AssignedDevices) != 0 || base.TimesyncRelayID != nil || base.WorkloadVmbusNoRp {
		return nil, nil, errors.New("sibling pair cannot inherit shared regions, endpoint ownership, assigned devices, a timesync route or WorkloadVmbusNoRp")
	}
	if config.ProtectedShared && base.Appliance != nil {
		return nil, nil, errors.New("protected pair workload cannot inherit appliance boot")
	}
	// Each guest owns independent mutable option structs; policy bytes are unchanged.
	clone := func(role Role, id, bundle string) (*uvm.OptionsLCOW, error) {
		options := *base
		common := *base.Options
		confidential := *base.ConfidentialLCOWOptions
		security := *base.ConfidentialCommonOptions
		options.Options, options.ConfidentialLCOWOptions = &common, &confidential
		options.ConfidentialCommonOptions = &security
		options.ID, options.BundleDirectory = id, bundle
		if config.VMResources != nil {
			index := 0
			if role == Workload {
				index = 1
			}
			config.VMResources[index].Apply(options.Options)
		}
		options.KernelBootOptions = strings.TrimSpace(base.KernelBootOptions + " hcs_shmem_diag.role=" + string(role))
		endpoint, err := Endpoint(role, group)
		if err != nil {
			return nil, err
		}
		options.SiblingCommunicationEndpoints = []hcsschema.SiblingCommunicationEndpoint{endpoint}
		if role == Workload {
			options.SiblingRoot = true
			options.WorkloadVmbusNoRp = config.WorkloadVmbusNoRp
			options.GuestStateFilePath = config.WorkloadGuestStateFile
			options.VPMemDeviceCount = 0
		} else {
			options.SiblingRoot = false
		}
		return &options, nil
	}
	workload, err := clone(Workload, base.ID, base.BundleDirectory)
	if err != nil {
		return nil, nil, err
	}
	diode, err := clone(Diode, base.ID+"-diode", filepath.Join(base.BundleDirectory, "diode"))
	return workload, diode, err
}

// pairOptions adds ordinary mapped-section settings to the common role options.
func pairOptions(base *uvm.OptionsLCOW, config *Config, group string, section *Section) (*uvm.OptionsLCOW, *uvm.OptionsLCOW, error) {
	workload, diode, err := commonPairOptions(base, config, group)
	if err != nil {
		return nil, nil, err
	}
	for _, options := range []*uvm.OptionsLCOW{workload, diode} {
		options.SharedMemoryRegions = []uvm.LCOWSharedMemoryRegion{{
			SectionName: section.HCSName, Length: int32(section.Size), AllowGuestWrite: true,
		}}
		options.SiblingCommunicationEndpoints[0].SharedMemorySectionName = section.HCSName
	}
	return workload, diode, nil
}

// Start creates the pair in-process. When the diode exports the workload's
// root disk, the workload cannot start GCS until that disk is available.
// For a protected Unikraft pair, starting the workload is not enough to return
// a sandbox: the shim must also verify the diode's services and seal admission
// to the shared memory. The diagnostic boot path never returns a sandbox.
// Protected errors run the single cleanup decision; incomplete owners stay
// retained in-process even when no sandbox task was published.
func Start(ctx context.Context, base *uvm.OptionsLCOW, config *Config) (_ *Pair, resultErr error) {
	ctx, cancelStartup := context.WithCancel(ctx)
	defer cancelStartup()
	if config == nil {
		return nil, errors.New("sibling pair config is nil")
	}
	config, err := config.validatedCopy()
	if err != nil {
		return nil, err
	}
	if config.Interactive && !filepath.IsAbs(config.directory) {
		return nil, errors.New("interactive sibling pairs require a file-loaded config with a control session directory")
	}
	if config.ProtectedShared {
		pair, err := startProtectedPair(ctx, base, config)
		if err != nil && pair != nil {
			err = errors.Join(err, pair.Close())
		}
		return pair, err
	}
	if config.Standalone {
		return startStandalone(ctx, base, config)
	}
	native, err := loadOwnedUnikraft(config)
	if err != nil {
		return nil, err
	}
	for _, module := range config.moduleInputs() {
		info, err := os.Stat(filepath.Join(config.ModuleDirectory, module))
		if err != nil {
			return nil, fmt.Errorf("sibling pair input %s is unavailable: %w", module, err)
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("sibling pair input %s is not a regular file", module)
		}
	}
	group, err := guid.NewV4()
	if err != nil {
		return nil, err
	}
	pair := &Pair{done: make(chan struct{}), unikraft: native != nil}
	var nativeControl *diodecontrol.Client
	defer func() {
		if resultErr != nil {
			if nativeControl != nil {
				resultErr = errors.Join(resultErr, nativeControl.Err())
			}
			if pair.unikraftConsole != nil {
				resultErr = errors.Join(resultErr, pair.unikraftConsole.Err())
			}
			resultErr = errors.Join(resultErr, pair.Close())
		}
	}()
	pair.section, err = CreateSection("hcsshim-sibling-"+group.String(), config.SharedMemoryBytes)
	if err != nil {
		return nil, err
	}
	pair.sectionCloser = pair.section
	workloadOptions, diodeOptions, err := pairOptions(base, config, group.String(), pair.section)
	if err != nil {
		return nil, err
	}
	if native != nil {
		if err := configureOwnedUnikraft(workloadOptions, diodeOptions, config, native, group.String(), ""); err != nil {
			return nil, err
		}
	}
	pair.cpuGroups, err = preparePairCPUGroups(ctx, config, workloadOptions, diodeOptions, cpugroup.HostOperations)
	if err != nil {
		return nil, err
	}
	if err := os.Mkdir(diodeOptions.BundleDirectory, 0700); err != nil {
		return nil, fmt.Errorf("create owned diode bundle: %w", err)
	}
	pair.Workload, err = uvm.CreateLCOW(ctx, workloadOptions)
	if pair.Workload != nil {
		pair.workloadCloser = pair.Workload
	}
	if err != nil {
		return nil, fmt.Errorf("create sibling workload: %w", err)
	}
	if native != nil {
		if err := pair.prepareOwnedUnikraft(diodeOptions, native, config.directory); err != nil {
			return nil, err
		}
		cancelOnProviderLoss(ctx, pair.unikraftConsole, cancelStartup)
	}
	pair.Diode, err = uvm.CreateLCOW(ctx, diodeOptions)
	if pair.Diode != nil {
		pair.diodeCloser = pair.Diode
	}
	if err != nil {
		return nil, fmt.Errorf("create sibling diode: %w", err)
	}
	if config.MediateGCS {
		if err := pair.Workload.ConfigureGCSRelay(pair.Diode); err != nil {
			return nil, fmt.Errorf("configure sibling GCS relay before boot: %w", err)
		}
	}
	dns, err := HostDNSServers()
	if err != nil {
		return nil, err
	}
	var diodeUplink string
	err = bootstrap(ctx, func(bootCtx context.Context) error {
		if err := pair.Workload.Start(bootCtx); err != nil {
			return fmt.Errorf("start sibling workload: %w", err)
		}
		return nil
	}, func(bootCtx context.Context) error {
		if err := pair.Diode.Start(bootCtx); err != nil {
			return fmt.Errorf("start sibling diode: %w", err)
		}
		if native != nil {
			var err error
			nativeControl, err = pair.Diode.NativeStorageControl()
			if err != nil {
				return err
			}
			cancelOnProviderLoss(ctx, nativeControl, cancelStartup)
			return pair.unikraftConsole.waitReady(bootCtx)
		}
		root, err := pair.Diode.SCSIManager.AddVirtualDisk(bootCtx,
			filepath.Join(workloadOptions.BundleDirectory, vmutils.DefaultDmVerityRootfsVhd), true, pair.Diode.ID(), "", nil)
		if err != nil {
			return fmt.Errorf("attach workload root to diode: %w", err)
		}
		// Root0 remains attached until both guests are stopped; never release it
		// under a live provider, even on a failed or canceled bootstrap.
		for _, name := range []string{"sibling_bus.ko", "diode_storvsp.ko", "diode_netvsp.ko", "diode_iptables", "demo.sh", "diode-controller"} {
			if err := pair.Diode.Share(bootCtx, filepath.Join(config.ModuleDirectory, name), "/run/sibling/"+name, true); err != nil {
				return err
			}
		}
		resolve, err := RPDeviceCommand(root.Controller(), root.LUN())
		if err != nil {
			return err
		}
		if _, err := runBootstrapGuest(bootCtx, pair.Diode, "diode root provider", BusLoadCommand("/run/sibling/sibling_bus.ko/sibling_bus.ko")+
			resolve+storageProviderCommand(config.StorageDirectIO)); err != nil {
			return fmt.Errorf("bootstrap permanent sibling root provider: %w", err)
		}
		uplink, cleanup, err := AttachUplink(bootCtx, pair.Diode)
		if err != nil {
			return err
		}
		pair.uplinkCleanup = cleanup
		diodeUplink = uplink.Address
		_, err = runBootstrapGuest(bootCtx, pair.Diode, "diode network and GCS relay", diodeBootstrapCommand(uplink, config.MediateGCS, config.PublishedTCPPorts...))
		return err
	})
	if err != nil {
		return nil, err
	}
	// Validate native route registration instead of guessing event IDs/GPAs.
	for _, item := range []struct {
		vm      *uvm.UtilityVM
		options *uvm.OptionsLCOW
	}{
		{pair.Diode, diodeOptions}, {pair.Workload, workloadOptions},
	} {
		if _, err := WaitForRoute(ctx, item.vm, item.options.SiblingCommunicationEndpoints[0]); err != nil {
			return nil, err
		}
	}
	for _, name := range []string{"sibling_bus.ko", "demo.sh", "diode-controller"} {
		if err := pair.Workload.Share(ctx, filepath.Join(config.ModuleDirectory, name), "/run/sibling/"+name, true); err != nil {
			return nil, err
		}
	}
	nicCtx, nicCancel := context.WithTimeout(ctx, 30*time.Second)
	defer nicCancel()
	nicCommand := workloadNICCommand()
	ip, gateway := "10.200.0.2", "10.200.0.1"
	if native != nil {
		nicCommand = workloadNICCommandForMAC(native.Network.PeerMAC.String())
		ip, gateway = native.Network.Peer.String(), native.Network.Provider.String()
	}
	device, err := runBootstrapGuest(nicCtx, pair.Workload, "workload peer NIC", demoToolsStage+nicCommand)
	if err != nil {
		return nil, err
	}
	device = strings.TrimSpace(device)
	if !guestresource.IsSiblingVMBusDeviceID(device) {
		return nil, fmt.Errorf("invalid workload peer NIC identity %q", device)
	}
	if err := pair.Workload.ConfigureSiblingNetworking(guestresource.LCOWNetworkAdapter{
		ID: device, DNSServerList: strings.Join(dns, ","),
		IPConfigs: []guestresource.LCOWIPConfig{{IPAddress: ip, PrefixLength: 30}},
		Routes:    []guestresource.LCOWRoute{{DestinationPrefix: "0.0.0.0/0", NextHop: gateway}},
	}); err != nil {
		return nil, err
	}
	if native != nil && len(config.PublishedTCPPorts) != 0 {
		if err := nativeControl.PublishTCPPorts(ctx, config.PublishedTCPPorts); err != nil {
			return nil, fmt.Errorf("publish owned workload TCP ports: %w", err)
		}
	}
	var control scsi.SiblingExportControl
	if native != nil {
		control = nativeControl
	} else {
		linuxControl, err := NewExportControl(pair.Diode)
		if err != nil {
			return nil, err
		}
		controlCtx, controlCancel := context.WithTimeout(ctx, 30*time.Second)
		defer controlCancel()
		if err := linuxControl.checkProvider(controlCtx); err != nil {
			return nil, err
		}
		control = linuxControl
	}
	backend, err := scsi.NewSiblingHostBackend(pair.Diode.SCSIManager, pair.Diode.ID(), control)
	if err != nil {
		return nil, err
	}
	if err := pair.Workload.ConfigureSiblingStorage(backend); err != nil {
		return nil, err
	}
	if config.Interactive {
		pair.interactiveCloser, err = startPairShells(pair, config.directory)
		if err != nil {
			return nil, fmt.Errorf("start sibling interactive shells: %w", err)
		}
	}
	if native != nil {
		if err := nativeControl.Err(); err != nil {
			return nil, err
		}
		if err := pair.unikraftConsole.Err(); err != nil {
			return nil, err
		}
	}
	provider := "linux"
	if native != nil {
		provider, diodeUplink = "unikraft", native.Network.Uplink.String()
	}
	if config.directory != "" {
		metadata, err := newBenchmarkNetwork(ip, diodeUplink, provider, pair.Workload.ID(), pair.Diode.ID())
		if err != nil {
			return nil, err
		}
		metadata.PublishedTCPPorts = append([]uint16(nil), config.PublishedTCPPorts...)
		if err := writeBenchmarkNetwork(config.directory, metadata); err != nil {
			return nil, err
		}
	}
	if native != nil {
		pair.watchOwnedProvider(nativeControl)
	} else {
		go func() {
			_ = pair.Diode.Wait()
			_ = pair.Close()
		}()
	}
	return pair, nil
}

func bootstrap(ctx context.Context, workload, diode func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	group, ctx := errgroup.WithContext(ctx)
	group.Go(func() error { return workload(ctx) })
	group.Go(func() error { return diode(ctx) })
	return group.Wait()
}

const demoToolsStage = `mkdir -p /run/sibling-exec && mount -t tmpfs -o exec,size=16m tmpfs /run/sibling-exec || exit 1; ` +
	`for tool in demo.sh diode-controller; do ` +
	`cp /run/sibling/$tool/$tool /run/sibling-exec/$tool && chmod 755 /run/sibling-exec/$tool || exit 1; done; `

// GCSRelayCommand starts the same guest relay for standalone and shim-owned pairs.
func GCSRelayCommand() string {
	return guestInstanceCommand(4, 3) + `rm -f /run/gcs-relay.ready; ` +
		`/bin/gcs -sibling-relay -relay-ready /run/gcs-relay.ready </dev/null >/run/gcs-relay.log 2>&1 & relay_pid=$!; ` +
		`echo "$relay_pid" >/run/gcs-relay.pid; ` +
		`relay_wait=0; until [ -f /run/gcs-relay.ready ]; do ` +
		`if ! kill -0 "$relay_pid" 2>/dev/null; then cat /run/gcs-relay.log; exit 1; fi; ` +
		`relay_wait=$((relay_wait + 1)); if [ "$relay_wait" -ge 100 ]; then ` +
		`kill "$relay_pid"; cat /run/gcs-relay.log; echo 'GCS relay startup timed out' >&2; exit 1; fi; ` +
		`sleep 0.1; done; echo 'GCS_RELAY_READY: workload control and stdio through diode; Plan9 unchanged'`
}

func diodeBootstrapCommand(uplink *Uplink, mediateGCS bool, ports ...uint16) string {
	command := diodeNetworkCommand(uplink)
	if len(ports) != 0 {
		command += " || exit 1"
	}
	for _, port := range ports {
		address := strings.SplitN(uplink.Address, "/", 2)[0]
		command += fmt.Sprintf(`; /run/sibling-exec/ipt iptables -w -t nat -A PREROUTING -i "$up" -d %s -p tcp --dport %d -j DNAT --to-destination 10.200.0.2:%d || exit 1`,
			Quote(address), port, port)
	}
	if mediateGCS {
		command += "; " + GCSRelayCommand()
	}
	return command
}

func diodeNetworkCommand(uplink *Uplink) string {
	return `insmod /run/sibling/diode_netvsp.ko/diode_netvsp.ko; ` +
		`until [ -e /sys/class/net/dvsp0 ]; do sleep 0.1; done; ` +
		`ip addr add 10.200.0.1/30 dev dvsp0; ip link set dvsp0 up; ` +
		`until up=; count=0; for p in /sys/class/net/*; do [ -e "$p/device" ] || continue; ` +
		`d=$(readlink -f "$p/device"); case ${d##*/} in bus*-relid*) continue;; esac; ` +
		`up=${p##*/}; count=$((count+1)); done; [ "$count" -le 1 ] || exit 1; [ "$count" -eq 1 ]; do sleep 0.1; done; ` +
		"ip addr add " + Quote(uplink.Address) + ` dev "$up"; ip link set "$up" up; ` +
		"ip route replace default via " + Quote(uplink.Gateway) + ` dev "$up"; ` +
		demoToolsStage +
		`cp /run/sibling/diode_iptables/diode_iptables /run/sibling-exec/ipt; chmod 755 /run/sibling-exec/ipt; ` +
		`echo 1 >/proc/sys/net/ipv4/ip_forward; ` +
		`/run/sibling-exec/ipt iptables -w -t nat -A POSTROUTING -s 10.200.0.0/30 -o "$up" -j MASQUERADE`
}

func workloadNICCommand() string {
	return workloadNICCommandForMAC("")
}

func workloadNICCommandForMAC(mac string) string {
	return BusLoadCommand("/run/sibling/sibling_bus.ko/sibling_bus.ko") +
		workloadNICDiscoveryCommandForMAC(mac)
}

// workloadNICDiscoveryCommandForMAC selects the peer NIC without provisioning
// modules. Callers must first load or require the registered sibling adapter.
func workloadNICDiscoveryCommandForMAC(mac string) string {
	return workloadNICDiscoveryCommand(mac, false)
}

// workloadNICDiscoveryCommand shares peer NIC discovery with protected setup,
// which requires an explicit kernel mode on every context-owned readiness poll.
func workloadNICDiscoveryCommand(mac string, requireMode bool) string {
	checkMAC := ""
	if mac != "" {
		checkMAC = `[ "$(cat "$p/address")" = ` + Quote(mac) + ` ] || { echo 'workload peer MAC differs from Unikraft manifest' >&2; exit 1; }; `
	}
	return DiscoveryShell + `until ` + OwnerReadyCommand(requireMode) + `; do sleep 0.1; done; ` +
		`set -- $(cat "$sb_instance"); [ "$#" -eq 5 ]; sb_bus=${1#*=}; [ "${2#*=}" = 3 ]; [ "${3#*=}" = 4 ]; [ "${4#*=}" = 4 ]; [ "${5#*=}" = 1 ]; ` +
		`until count=0; dev=; for p in /sys/class/net/*; do [ -e "$p/device" ] || continue; ` +
		`d=$(readlink -f "$p/device"); case ${d##*/} in bus${sb_bus}-relid*) ` +
		`[ "$(basename "$(readlink "$p/device/driver")")" = hv_netvsc ] || exit 1; ` + checkMAC + `dev=${d##*/}; count=$((count+1));; ` +
		`*) echo 'direct RP NIC detected on workload' >&2; exit 1;; esac; done; [ "$count" -le 1 ] || exit 1; ` +
		`[ "$count" -eq 1 ]; do sleep 0.1; done; printf '%s\n' "$dev"`
}

// Close makes one cleanup decision. Protected native dispatch is serialized with
// termination and reclaim. Evidence listeners are joined before termination;
// ordinary child-task and guest I/O cannot authorize or veto native reclaim.
// Native incompleteness and released-with-publication-failure are cached, never replayed.
func (p *Pair) Close() error {
	return p.close(nil)
}

func (p *Pair) close(cause error) error {
	if p == nil {
		return nil
	}
	if p.protected != nil {
		p.protected.stop(cause)
		// All callers share the one decision, including publication failures.
		p.closeOnce.Do(func() {
			p.closeErr = p.protected.close()
		})
		return p.closeErr
	}
	p.closeOnce.Do(func() {
		p.closeErr = cause
		if p.done != nil {
			close(p.done)
		}
		if p.interactiveCloser != nil {
			p.closeErr = errors.Join(p.closeErr, p.interactiveCloser.Close())
		}
		// The provider and section outlive the consumer, including failed boots.
		if p.workloadCloser != nil {
			p.closeErr = errors.Join(p.closeErr, p.workloadCloser.Close())
		}
		if p.diodeCloser != nil {
			p.closeErr = errors.Join(p.closeErr, p.diodeCloser.Close())
		}
		if p.unikraftConsole != nil {
			p.closeErr = errors.Join(p.closeErr, p.unikraftConsole.Close())
		}
		if p.uplinkCleanup != nil {
			p.closeErr = errors.Join(p.closeErr, p.uplinkCleanup())
		}
		if p.sectionCloser != nil {
			p.closeErr = errors.Join(p.closeErr, p.sectionCloser.Close())
		}
		if p.cpuGroups != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			p.closeErr = errors.Join(p.closeErr, p.cpuGroups.Close(ctx))
		}
		if p.controlSession != nil {
			p.closeErr = errors.Join(p.closeErr, p.controlSession.Close())
		}
	})
	return p.closeErr
}
