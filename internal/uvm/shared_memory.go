//go:build windows

package uvm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Microsoft/go-winio/pkg/guid"
	"github.com/Microsoft/hcsshim/internal/computecore"
	"github.com/Microsoft/hcsshim/internal/hcs"
	"github.com/Microsoft/hcsshim/internal/hcs/resourcepaths"
	hcsschema "github.com/Microsoft/hcsshim/internal/hcs/schema2"
	hcsv2 "github.com/Microsoft/hcsshim/internal/hcs/v2"
	"github.com/Microsoft/hcsshim/internal/protocol/guestrequest"
	"golang.org/x/sys/windows"
)

const sharedMemoryRegionProperty = "SharedMemoryRegion"

// SharedMemoryRegions returns owned copies of configured region properties,
// including cached protected receipts. It does not refresh native lifecycle
// state, prove progress/absence, or authorize release. GPA values are 4-KiB page
// indices. Query/decode failures return no usable regions. Callers serialize
// protected actions and observations; the system protects its handle lifetime.
func (uvm *UtilityVM) SharedMemoryRegions(ctx context.Context) ([]hcsschema.SharedMemoryRegionInfo, error) {
	if uvm.hcsSystem == nil {
		return nil, fmt.Errorf("utility VM has no HCS compute system")
	}

	props, err := uvm.hcsSystem.PropertiesV2(ctx, hcsschema.PTSharedMemoryRegion)
	if err == nil {
		return props.SharedMemoryRegionInfo, nil
	}
	if !errors.Is(err, hcs.ErrElementNotFound) {
		return nil, fmt.Errorf("query shared-memory regions: %w", err)
	}

	props, queryErr := uvm.hcsSystem.PropertiesV3(
		ctx,
		&hcsschema.PropertyQuery{
			Queries: map[string]interface{}{
				sharedMemoryRegionProperty: nil,
			},
		},
	)
	if queryErr != nil {
		return nil, fmt.Errorf(
			"query shared-memory regions with legacy and named properties: "+
				"legacy: %v; named: %w",
			err,
			queryErr,
		)
	}
	if len(props.SharedMemoryRegionInfo) > 0 {
		return props.SharedMemoryRegionInfo, nil
	}

	response, ok := props.PropertyResponses[sharedMemoryRegionProperty]
	if !ok || len(response.Response) == 0 {
		return nil, fmt.Errorf(
			"named shared-memory property returned no response",
		)
	}

	regions, parseErr := parseSharedMemoryRegionResponse(response.Response)
	if parseErr != nil {
		return nil, fmt.Errorf(
			"decode named shared-memory property response %s: %w",
			response.Response,
			parseErr,
		)
	}
	return regions, nil
}

// parseSharedMemoryRegionResponse accepts the ordinary array/legacy wrappers.
// A malformed private frame must not lose its error through a wrapper retry;
// all shapes use the strict versioned decoder, publishing nothing on error.
// Ordinary optional fields and null/empty arrays keep their existing behavior.
func parseSharedMemoryRegionResponse(
	response json.RawMessage,
) ([]hcsschema.SharedMemoryRegionInfo, error) {
	trimmed := bytes.TrimSpace(response)
	if (len(trimmed) != 0 && trimmed[0] == '[') || bytes.Equal(trimmed, []byte("null")) {
		var regions []hcsschema.SharedMemoryRegionInfo
		if err := json.Unmarshal(response, &regions); err != nil {
			return nil, err
		}
		return regions, nil
	}

	var wrapped struct {
		SharedMemoryRegionInfo []hcsschema.SharedMemoryRegionInfo `json:"SharedMemoryRegionInfo"`
		Regions                []hcsschema.SharedMemoryRegionInfo `json:"Regions"`
	}
	if err := json.Unmarshal(response, &wrapped); err != nil {
		return nil, err
	}
	if len(wrapped.SharedMemoryRegionInfo) > 0 {
		return wrapped.SharedMemoryRegionInfo, nil
	}
	if len(wrapped.Regions) > 0 {
		return wrapped.Regions, nil
	}
	return nil, fmt.Errorf("response contains no shared-memory regions")
}

// SharedMemoryByteGPA converts the native unsigned 4-KiB page index into bytes.
// Length is a positive, page-aligned byte count. Shift/end overflow returns no
// usable address; GPA zero is valid and does not by itself imply installation.
func SharedMemoryByteGPA(page uint64, length int64) (uint64, error) {
	if length <= 0 || length%4096 != 0 || page > math.MaxUint64>>12 {
		return 0, fmt.Errorf("invalid shared-memory page/length: %d/%d", page, length)
	}
	address := page << 12
	if uint64(length) > math.MaxUint64-address {
		return 0, fmt.Errorf("shared-memory byte range overflows")
	}
	return address, nil
}

// ValidateProtectedSharedRegion checks immutable non-hidden protected settings.
// Signed schema byte fields are checked before conversion; both creation roles
// are explicit. This neither validates an action's lease/range nor acquires
// authority: the actual controller capability must accompany native dispatch.
func ValidateProtectedSharedRegion(r hcsschema.SharedMemoryRegion) error {
	if !r.ProtectedShared || r.HiddenFromGuest ||
		r.SectionName == "" || r.ProtectedSharedControllerUri == "" ||
		r.StartOffset < 0 || r.StartOffset%4096 != 0 || r.Length <= 0 || r.Length%4096 != 0 {
		return fmt.Errorf("invalid non-hidden protected shared-memory configuration")
	}
	if r.ProtectedSharedBackingMode != hcsschema.ProtectedSharedBackingBootstrap &&
		r.ProtectedSharedBackingMode != hcsschema.ProtectedSharedBackingImport {
		return fmt.Errorf("protected shared-memory requires explicit Bootstrap or Import mode")
	}
	if uint64(r.Length) > math.MaxUint64-uint64(r.StartOffset) {
		return fmt.Errorf("protected section byte range overflows")
	}
	if (r.ProtectedSharedPurpose != "" && !r.ProtectedSharedPurpose.Valid()) ||
		(r.ProtectedSharedPurpose == "" && r.SealBackingAfterInstall != nil) {
		return errors.New("invalid protected shared-memory purpose/startup seal choice")
	}
	return nil
}

// protectedEndpointRegion locates the protected link named by the sole endpoint.
// Legacy diagnostic regions need not have an endpoint; they do not match here.
func protectedEndpointRegion(opts *OptionsLCOW, role hcsschema.SiblingCommunicationEndpointRole) *LCOWSharedMemoryRegion {
	if len(opts.SiblingCommunicationEndpoints) != 1 {
		return nil
	}
	endpoint := opts.SiblingCommunicationEndpoints[0]
	if endpoint.Role != role {
		return nil
	}
	var found *LCOWSharedMemoryRegion
	for i := range opts.SharedMemoryRegions {
		r := &opts.SharedMemoryRegions[i]
		if !r.ProtectedShared || !strings.EqualFold(r.SectionName, endpoint.SharedMemorySectionName) ||
			(r.ProtectedSharedPurpose != "" && r.ProtectedSharedPurpose != hcsschema.ProtectedSharedPurposeSibling) {
			continue
		}
		if found != nil {
			return nil
		}
		found = r
	}
	return found
}

// protectedWorkloadLink returns the mediated workload's protected Import region.
func protectedWorkloadLink(opts *OptionsLCOW) *LCOWSharedMemoryRegion {
	if opts.ConfidentialLCOWOptions == nil || !opts.SiblingRoot {
		return nil
	}
	r := protectedEndpointRegion(opts, hcsschema.SiblingCommunicationEndpointRoleWorkload)
	if r == nil || r.ProtectedSharedBackingMode != hcsschema.ProtectedSharedBackingImport {
		return nil
	}
	return r
}

// validatePairedProtectedRegions checks the fixed per-VM shape and startup policy.
func validatePairedProtectedRegions(opts *OptionsLCOW) error {
	if opts.ConfidentialLCOWOptions == nil || opts.ConfidentialCommonOptions == nil {
		return errors.New("paired protected regions require confidential LCOW options")
	}
	if !opts.SecurityPolicyEnabled || opts.GuestStateFilePath == "" {
		return errors.New("paired protected regions require a security-enabled VMGS boot")
	}
	role := hcsschema.SiblingCommunicationEndpointRoleBackend
	mode := hcsschema.ProtectedSharedBackingBootstrap
	var attestationBytes int32 = 0x200000
	if opts.SiblingRoot {
		role = hcsschema.SiblingCommunicationEndpointRoleWorkload
		mode = hcsschema.ProtectedSharedBackingImport
		attestationBytes = 0x202000
	}
	link := protectedEndpointRegion(opts, role)
	if opts.HclEnabled == nil || *opts.HclEnabled || len(opts.SharedMemoryRegions) != 2 ||
		link == nil || link.ProtectedSharedPurpose != hcsschema.ProtectedSharedPurposeSibling ||
		link.Length != 32<<20 || link.ProtectedSharedBackingMode != mode ||
		sealsProtectedBacking(*link) != opts.SiblingRoot || opts.SiblingRoot != opts.WorkloadVmbusNoRp {
		return errors.New("invalid paired protected sibling link or VM role")
	}
	group, err := guid.FromString(opts.SiblingCommunicationEndpoints[0].GroupID)
	if err != nil || group == (guid.GUID{}) {
		return errors.New("paired protected endpoint requires a nonzero group GUID")
	}
	for i := range opts.SharedMemoryRegions {
		r := &opts.SharedMemoryRegions[i]
		if !r.ProtectedShared || !r.AllowGuestWrite || r.StartOffset != 0 ||
			(r != link && (r.ProtectedSharedPurpose != hcsschema.ProtectedSharedPurposeAttestation ||
				r.Length != attestationBytes || r.ProtectedSharedBackingMode != hcsschema.ProtectedSharedBackingBootstrap ||
				!sealsProtectedBacking(*r))) {
			return errors.New("invalid paired protected attestation or mapping settings")
		}
	}
	return nil
}

// sealsProtectedBacking resolves the default-off startup choice.
func sealsProtectedBacking(r hcsschema.SharedMemoryRegion) bool {
	return r.SealBackingAfterInstall != nil && *r.SealBackingAfterInstall
}

// validateProtectedSharedOptions checks startup-only fields and exact borrowed
// file-capability matches before creation. Bootstrap expects lease zero; Import
// requires the observed nonzero lease. Ordinary settings remain resource-free
// and cannot smuggle private fields. Paired VMs borrow one distinct controller
// per region; legacy sibling-root boot permits only one Import region.
// It neither closes originals nor proves that the underlying handles are valid.
func validateProtectedSharedOptions(opts *OptionsLCOW) error {
	controllers := make(map[string]bool)
	sections := make(map[string]bool)
	paired := false
	for _, r := range opts.SharedMemoryRegions {
		paired = paired || r.ProtectedSharedPurpose != ""
	}
	if paired {
		if err := validatePairedProtectedRegions(opts); err != nil {
			return err
		}
	}
	for _, r := range opts.SharedMemoryRegions {
		if !r.ProtectedShared {
			if r.ProtectedSharedControllerUri != "" ||
				(r.ProtectedSharedBackingMode != "" && r.ProtectedSharedBackingMode != hcsschema.ProtectedSharedBackingNone) ||
				(r.ProtectedSharedOperation != "" && r.ProtectedSharedOperation != hcsschema.ProtectedSharedNone) ||
				r.ProtectedSharedLeaseId != 0 || r.ProtectedSharedLifetimeId != 0 ||
				r.ProtectedSharedPageIndex != 0 || r.ProtectedSharedPageCount != 0 ||
				r.ProtectedSharedPurpose != "" || r.SealBackingAfterInstall != nil {
				return fmt.Errorf("private shared-memory fields without protected opt-in")
			}
			continue
		}
		if err := ValidateProtectedSharedRegion(r); err != nil {
			return err
		}
		// A mediated workload root uses the diode's single installed backing.
		// Do not admit Bootstrap or a mixture with ordinary/other regions.
		if !paired && opts.SiblingRoot && (len(opts.SharedMemoryRegions) != 1 ||
			r.ProtectedSharedBackingMode != hcsschema.ProtectedSharedBackingImport) {
			return fmt.Errorf("protected sibling-root boot requires a single Import region")
		}
		if (r.ProtectedSharedOperation != "" && r.ProtectedSharedOperation != hcsschema.ProtectedSharedNone) ||
			r.ProtectedSharedLifetimeId != 0 || r.ProtectedSharedPageIndex != 0 || r.ProtectedSharedPageCount != 0 ||
			(r.ProtectedSharedBackingMode == hcsschema.ProtectedSharedBackingBootstrap && r.ProtectedSharedLeaseId != 0) ||
			(r.ProtectedSharedBackingMode == hcsschema.ProtectedSharedBackingImport && r.ProtectedSharedLeaseId == 0) {
			return fmt.Errorf("invalid protected startup action or expected lease")
		}
		section, uri := strings.ToUpper(r.SectionName), strings.ToUpper(r.ProtectedSharedControllerUri)
		if sections[section] || controllers[uri] {
			return fmt.Errorf("duplicate protected shared-memory section %q", r.SectionName)
		}
		sections[section] = true
		controllers[uri] = true
	}
	if opts.Appliance != nil && len(controllers) != 0 {
		if err := validateProtectedApplianceBootstrap(opts); err != nil {
			return err
		}
	}

	// A URI is only a selector. Exactly one real file resource must back each
	// selected controller, and private options must not attach unrelated handles.
	seen := make(map[string]bool)
	handles := make(map[syscall.Handle]bool)
	for _, resource := range opts.ProtectedSharedResources {
		uri := strings.ToUpper(resource.URI)
		if !controllers[uri] || seen[uri] || handles[resource.Handle] ||
			resource.Type != computecore.HcsResourceTypeFile ||
			resource.Handle == 0 || resource.Handle == syscall.InvalidHandle {
			return fmt.Errorf("invalid, duplicate or unselected protected controller capability")
		}
		seen[uri] = true
		handles[resource.Handle] = true
	}
	for uri := range controllers {
		if !seen[uri] {
			return fmt.Errorf("protected startup requires controller capability %q", uri)
		}
	}
	if paired {
		// Both controllers are accounted for. Different handle values may
		// still be duplicates of the same controller file.
		compare := windows.NewLazySystemDLL("kernelbase.dll").NewProc("CompareObjectHandles")
		if err := compare.Find(); err != nil {
			return fmt.Errorf("compare paired protected controller capabilities: %w", err)
		}
		a, b := opts.ProtectedSharedResources[0], opts.ProtectedSharedResources[1]
		if same, _, _ := compare.Call(uintptr(a.Handle), uintptr(b.Handle)); same != 0 {
			return errors.New("paired regions cannot share a controller file")
		}
	}
	return nil
}

// validateProtectedApplianceBootstrap restricts protected VMGS appliances to
// the owned diode geometry, prepared uplink and permanent root0. VerifyOptions
// also applies its normal appliance checks; Start must still validate the export.
func validateProtectedApplianceBootstrap(opts *OptionsLCOW) error {
	region := protectedEndpointRegion(opts, hcsschema.SiblingCommunicationEndpointRoleBackend)
	if opts.Options == nil || opts.ConfidentialLCOWOptions == nil || opts.ConfidentialCommonOptions == nil ||
		!opts.Appliance.NativeStorageControl || opts.SiblingRoot || opts.UseGuestConnection ||
		opts.WorkloadVmbusNoRp || opts.TimesyncRelayID != nil || opts.DisableTimeSyncService ||
		opts.VPMemDeviceCount != 0 || len(opts.AssignedDevices) != 0 ||
		region == nil || (region.ProtectedSharedPurpose == "" && len(opts.SharedMemoryRegions) != 1) ||
		region.ProtectedSharedBackingMode != hcsschema.ProtectedSharedBackingBootstrap ||
		region.StartOffset != 0 || region.Length != 32<<20 || !region.AllowGuestWrite ||
		len(opts.SiblingCommunicationEndpoints) != 1 {
		return errors.New("protected appliance requires one native diode Bootstrap region and endpoint")
	}
	endpoint := opts.SiblingCommunicationEndpoints[0]
	group, err := guid.FromString(endpoint.GroupID)
	if err != nil || group == (guid.GUID{}) || endpoint.Role != hcsschema.SiblingCommunicationEndpointRoleBackend ||
		!strings.EqualFold(endpoint.SharedMemorySectionName, region.SectionName) {
		return errors.New("protected appliance requires the Bootstrap region's matching backend endpoint and group")
	}
	if opts.ProcessorCount != 1 || opts.MemorySizeInMB != 130 {
		return errors.New("protected appliance requires one VP and 130 MiB of VM memory")
	}
	if len(opts.Appliance.NetworkAdapters) != 1 {
		return errors.New("protected appliance requires one prepared uplink")
	}
	for id, adapter := range opts.Appliance.NetworkAdapters {
		nic, nicErr := guid.FromString(id)
		uplink, uplinkErr := guid.FromString(adapter.EndpointId)
		mac, macErr := net.ParseMAC(adapter.MacAddress)
		if nicErr != nil || nic == (guid.GUID{}) || uplinkErr != nil || uplink == (guid.GUID{}) ||
			macErr != nil || len(mac) != 6 || mac[0]&1 != 0 || bytes.Equal(mac, []byte{0, 0, 0, 0, 0, 0}) {
			return errors.New("protected appliance uplink requires a valid adapter ID, endpoint ID and unicast MAC")
		}
	}
	slots, err := applianceStorageSlots(opts.Appliance)
	if err != nil {
		return err
	}
	root := opts.Appliance.SCSI[guestrequest.ScsiControllerGuids[0]].Attachments["0"]
	if len(slots) != 1 || !filepath.IsAbs(root.Path) {
		return errors.New("protected appliance requires only a permanent absolute read-only root0 attachment")
	}
	return nil
}

// ValidateProtectedSharedOperationResultStructure checks versioned cached
// framing, local owner consistency and immutable lease/page identity. pages uses
// 4-KiB units; lease zero permits discovery. It does not judge action success.
// InitializedPages is a retained known prefix, never live inventory or reclaim
// proof. The caller exclusively owns p; failure does not invalidate owned native
// resources or authorize discarding progress/owners.
func ValidateProtectedSharedOperationResultStructure(p *hcsschema.ProtectedSharedRegionInfo, lease, pages uint64) error {
	if p == nil || p.LeaseId == 0 || pages == 0 ||
		(lease != 0 && p.LeaseId != lease) || p.PageCount != pages ||
		p.InitializedPages > pages || p.PagesProcessed > 4 || uint64(p.PagesProcessed) > pages ||
		(!p.OperationResultValid && (p.PagesProcessed != 0 || p.OperationStatus != 0)) ||
		(p.Removed && (p.Prepared || p.Installed)) ||
		(p.Installed && (!p.Prepared || p.InitializedPages != pages)) {
		return fmt.Errorf("malformed or mismatched protected operation receipt")
	}
	switch p.Version {
	case 2:
		if p.ProtectedSharedPurpose == "" && p.StartupSealedPages == nil {
			return nil
		}
	case 3:
		if p.ProtectedSharedPurpose.Valid() && p.StartupSealedPages != nil &&
			*p.StartupSealedPages <= p.InitializedPages {
			return nil
		}
	}
	return errors.New("invalid protected receipt revision or startup prefix")
}

// ValidateProtectedSharedRegionResult binds cached progress to the configured
// region and its actual lease, without requiring the last action to succeed.
func ValidateProtectedSharedRegionResult(p *hcsschema.ProtectedSharedRegionInfo, r hcsschema.SharedMemoryRegion) error {
	if err := ValidateProtectedSharedOperationResultStructure(p, r.ProtectedSharedLeaseId, uint64(r.Length)/4096); err != nil {
		return err
	}
	if p.ProtectedSharedPurpose != r.ProtectedSharedPurpose ||
		(!sealsProtectedBacking(r) && p.StartupSealedPages != nil && *p.StartupSealedPages != 0) {
		return errors.New("protected receipt purpose or startup prefix disagrees with configuration")
	}
	return nil
}

// ValidatePairedProtectedStartupResult checks Install and the exact startup
// seal completion against the region's immutable policy and final native batch.
func ValidatePairedProtectedStartupResult(p *hcsschema.ProtectedSharedRegionInfo, r hcsschema.SharedMemoryRegion) error {
	if err := ValidateProtectedSharedRegionResult(p, r); err != nil {
		return err
	}
	if p.Version != 3 || !p.Prepared || !p.Installed || p.Removed ||
		p.InitializedPages != p.PageCount || p.OperationHresult != 0 || p.OperationStatus != 0 {
		return errors.New("missing successful paired protected installation")
	}
	if sealsProtectedBacking(r) {
		if *p.StartupSealedPages != p.PageCount || !p.OperationResultValid ||
			p.PagesProcessed != uint32((p.PageCount-1)%4+1) {
			return errors.New("missing complete startup seal")
		}
	} else if p.OperationResultValid {
		return errors.New("unexpected native batch for startup-open region")
	}
	return nil
}

// validateProtectedSharedOperationStatus reads an already structurally checked
// cached receipt. Failed HRESULT/native NTSTATUS returns diagnostics without
// modifying the receipt. No native query, ownership change or progress inference
// occurs; native status is meaningful only when OperationResultValid is true.
func validateProtectedSharedOperationStatus(p *hcsschema.ProtectedSharedRegionInfo) error {
	if p.OperationHresult&0x80000000 != 0 ||
		(p.OperationResultValid && p.OperationStatus&0x80000000 != 0) {
		return fmt.Errorf("protected action failed: HRESULT=%#08x native-valid=%t status=%#08x processed=%d",
			p.OperationHresult, p.OperationResultValid, p.OperationStatus, p.PagesProcessed)
	}
	return nil
}

// ValidateProtectedSharedOperationResult validates cached structure and status,
// retaining the caller-owned receipt on error. pages uses 4-KiB units; lease
// zero permits discovery. False native validity is legitimate for Install/Remove
// but does not mean zero work. This is not live state or release authorization.
func ValidateProtectedSharedOperationResult(p *hcsschema.ProtectedSharedRegionInfo, lease, pages uint64) error {
	if err := ValidateProtectedSharedOperationResultStructure(p, lease, pages); err != nil {
		return err
	}
	return validateProtectedSharedOperationStatus(p)
}

// ValidateProtectedSharedStartupResult checks the cached result immediately
// after successful native Start, before other actions replace it. Startup owns
// Bootstrap prepare/init/root-revoke/Install or Import/Install, not a GCS helper.
// Install success has no native lifecycle frame: false validity and zero
// status/prefix are required alongside local installed/full-init evidence.
// pages is 4-KiB pages; lease zero discovers the Bootstrap lease. This diagnostic
// snapshot is not a live mapping inventory; callers serialize actions/reads.
func ValidateProtectedSharedStartupResult(p *hcsschema.ProtectedSharedRegionInfo, lease, pages uint64) error {
	if err := ValidateProtectedSharedOperationResult(p, lease, pages); err != nil {
		return err
	}
	if p.Version != 2 || !p.Prepared || !p.Installed || p.Removed || p.InitializedPages != pages || p.OperationResultValid {
		return fmt.Errorf("missing completed protected startup installation receipt")
	}
	return nil
}

// protectedSharedOperationReceipt obtains the section's cached receipt and checks
// geometry, byte-GPA conversion and optional actual lease. It returns diagnostics
// even on structural failure, but those are not validated progress. The caller
// serializes reads/actions; missing or duplicate regions never imply absence of
// native work. No lifecycle operation or live reconciliation is performed.
func (uvm *UtilityVM) protectedSharedOperationReceipt(ctx context.Context, region hcsschema.SharedMemoryRegion) (*hcsschema.ProtectedSharedRegionInfo, error) {
	if err := ValidateProtectedSharedRegion(region); err != nil {
		return nil, err
	}
	regions, err := uvm.SharedMemoryRegions(ctx)
	if err != nil {
		return nil, err
	}
	var found *hcsschema.SharedMemoryRegionInfo
	for i := range regions {
		if strings.EqualFold(regions[i].SectionName, region.SectionName) {
			if found != nil {
				return nil, fmt.Errorf("duplicate protected region response")
			}
			found = &regions[i]
		}
	}
	if found == nil {
		return nil, fmt.Errorf("missing protected region response")
	}
	p := found.ProtectedShared
	if _, err := SharedMemoryByteGPA(found.GuestPhysicalAddress, int64(region.Length)); err != nil {
		return p, err
	}
	return p, ValidateProtectedSharedRegionResult(p, region)
}

// ProtectedSharedOperationResult returns a structurally/status-checked cached
// receipt, including diagnostics on error. Region Length is bytes; its nonzero
// lease must match. Callers serialize observations and actions. Neither a query
// failure nor a cached zero prefix proves no work, absence or safe release.
func (uvm *UtilityVM) ProtectedSharedOperationResult(ctx context.Context, region hcsschema.SharedMemoryRegion) (*hcsschema.ProtectedSharedRegionInfo, error) {
	p, err := uvm.protectedSharedOperationReceipt(ctx, region)
	if err == nil {
		err = validateProtectedSharedOperationStatus(p)
	}
	return p, err
}

// ProtectedSharedModifyOutcome separates native submission attempts, action
// errors and independent cached-receipt observation errors. Dispatched is not
// proof of native execution. ReceiptError covers acquisition/structure only,
// not the action's cached HRESULT. A nonnil Receipt on any failure is diagnostic,
// not correlated live progress: an HCS failure before reaching the worker can
// leave an older cache. Never reconcile absence/reclaim or retry from that cache.
type ProtectedSharedModifyOutcome struct {
	Dispatched   bool
	ActionError  error
	Receipt      *hcsschema.ProtectedSharedRegionInfo
	ReceiptError error
}

// validateProtectedSharedModify checks immutable region settings, actual nonzero
// lease, page bounds and borrowed controller selector/type/handle before dispatch.
// Native checks authoritative identity/rights and immutable equality. Only
// admission/cleanup are allowed; Initialize/Install and preparation are retired
// Modify actions. It neither owns resources nor performs native work.
func validateProtectedSharedModify(region hcsschema.SharedMemoryRegion, resource hcsv2.OperationResource) error {
	if err := ValidateProtectedSharedRegion(region); err != nil {
		return err
	}
	if resource.URI != region.ProtectedSharedControllerUri ||
		resource.Type != computecore.HcsResourceTypeFile ||
		resource.Handle == 0 || resource.Handle == syscall.InvalidHandle ||
		region.ProtectedSharedLeaseId == 0 {
		return fmt.Errorf("protected operation controller or actual lease mismatch")
	}
	pages := uint64(region.Length) / 4096
	switch region.ProtectedSharedOperation {
	case hcsschema.ProtectedSharedRemove:
		if region.ProtectedSharedLifetimeId != 0 || region.ProtectedSharedPageIndex != 0 || region.ProtectedSharedPageCount != 0 {
			return fmt.Errorf("invalid protected removal range")
		}
	case hcsschema.ProtectedSharedSeal, hcsschema.ProtectedSharedBeginTeardown, hcsschema.ProtectedSharedReclaim:
		if region.ProtectedSharedOperation == hcsschema.ProtectedSharedSeal && sealsProtectedBacking(region) {
			return errors.New("cannot repeat startup seal through Modify")
		}
		if region.ProtectedSharedPageCount == 0 || region.ProtectedSharedPageCount > 4 ||
			region.ProtectedSharedPageIndex >= pages ||
			uint64(region.ProtectedSharedPageCount) > pages-region.ProtectedSharedPageIndex {
			return fmt.Errorf("invalid protected control page range")
		}
	default:
		return fmt.Errorf("unsupported protected Modify action %q", region.ProtectedSharedOperation)
	}
	return nil
}

// ModifyProtectedSharedWithOutcome validates and submits one admission/cleanup
// action, borrowing the original controller through native completion. The
// caller serializes the whole action/read pair and retains immutable settings.
// Length/offset are bytes; private ranges use 4-KiB pages. Preflight failure
// does not query an older cache. After dispatch, receipt acquisition always has
// a bounded five-second budget, detached only if the action context expired.
// Cancellation/failed receipt acquisition never proves no work or safe release.
func (uvm *UtilityVM) ModifyProtectedSharedWithOutcome(ctx context.Context, region hcsschema.SharedMemoryRegion, resource hcsv2.OperationResource) ProtectedSharedModifyOutcome {
	var outcome ProtectedSharedModifyOutcome
	if region.ProtectedSharedPurpose == "" && region.SealBackingAfterInstall != nil {
		outcome.ActionError = errors.New("protected Modify cannot specify a startup seal without a region purpose")
		return outcome
	}
	if opts, ok := uvm.createOpts.(*OptionsLCOW); ok {
		for _, created := range opts.SharedMemoryRegions {
			if !strings.EqualFold(created.SectionName, region.SectionName) {
				continue
			}
			if (region.ProtectedSharedPurpose != "" && region.ProtectedSharedPurpose != created.ProtectedSharedPurpose) ||
				(region.SealBackingAfterInstall != nil &&
					(created.ProtectedSharedPurpose == "" || sealsProtectedBacking(region) != sealsProtectedBacking(created))) ||
				(region.ProtectedSharedOperation == hcsschema.ProtectedSharedSeal && sealsProtectedBacking(created)) {
				outcome.ActionError = errors.New("protected Modify cannot change or repeat the startup seal policy")
				return outcome
			}
			// Bind the receipt to creation policy even when Modify omitted it.
			region.ProtectedSharedPurpose = created.ProtectedSharedPurpose
			region.SealBackingAfterInstall = created.SealBackingAfterInstall
			break
		}
	}
	if err := validateProtectedSharedModify(region, resource); err != nil {
		outcome.ActionError = err
		return outcome
	}
	if uvm.hcsSystem == nil {
		outcome.ActionError = fmt.Errorf("protected operation has no compute system")
		return outcome
	}
	outcome.Dispatched, outcome.ActionError = uvm.hcsSystem.ModifyWithResourcesOutcome(ctx, &hcsschema.ModifySettingRequest{
		ResourcePath: resourcepaths.SharedMemoryRegionResourcePath,
		RequestType:  "Update",
		Settings:     region,
	}, []hcsv2.OperationResource{resource})
	if !outcome.Dispatched {
		return outcome
	}

	// Preserve post-cancellation diagnostics without an unbounded query, and
	// without treating a cache as proof that the submitted action ran.
	queryParent := ctx
	if ctx.Err() != nil {
		queryParent = context.WithoutCancel(ctx)
	}
	queryCtx, cancel := context.WithTimeout(queryParent, 5*time.Second)
	defer cancel()
	outcome.Receipt, outcome.ReceiptError = uvm.protectedSharedOperationReceipt(queryCtx, region)
	if outcome.ReceiptError == nil {
		// A structurally intact cache can still contradict the submitted
		// action's framing/bounds. Preserve it as diagnostics, not progress.
		p := outcome.Receipt
		if region.ProtectedSharedOperation == hcsschema.ProtectedSharedRemove {
			if p.OperationResultValid {
				outcome.ReceiptError = errors.New("unexpected native lifecycle frame for removal")
			}
		} else if p.OperationResultValid && p.PagesProcessed > region.ProtectedSharedPageCount {
			outcome.ReceiptError = errors.New("native prefix exceeds requested page count")
		}
	}
	return outcome
}

// ModifyProtectedShared returns cached diagnostics even on failure, joining
// action and independent receipt/status errors. A successful call requires the
// action's complete native prefix, or Remove's local owner flags and no native
// frame. InitializedPages is retained history, never reclaim proof. Borrowed
// controller ownership and whole action/read serialization remain with callers;
// no retries or cached-progress reconciliation occur on uncertainty.
func (uvm *UtilityVM) ModifyProtectedShared(ctx context.Context, region hcsschema.SharedMemoryRegion, resource hcsv2.OperationResource) (*hcsschema.ProtectedSharedRegionInfo, error) {
	outcome := uvm.ModifyProtectedSharedWithOutcome(ctx, region, resource)
	if !outcome.Dispatched {
		return outcome.Receipt, outcome.ActionError
	}
	p, receiptErr := outcome.Receipt, outcome.ReceiptError
	if receiptErr == nil {
		receiptErr = validateProtectedSharedOperationStatus(p)
	}
	if receiptErr == nil {
		if region.ProtectedSharedOperation == hcsschema.ProtectedSharedRemove {
			if p.OperationResultValid || !p.Removed {
				receiptErr = errors.New("missing actual removal ownership receipt")
			}
		} else if !p.OperationResultValid || p.PagesProcessed != region.ProtectedSharedPageCount {
			receiptErr = errors.New("missing complete native operation receipt")
		}
	}
	return p, errors.Join(outcome.ActionError, receiptErr)
}
