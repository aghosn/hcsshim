//go:build windows

package sibling

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	hcsschema "github.com/Microsoft/hcsshim/internal/hcs/schema2"
	hcsv2 "github.com/Microsoft/hcsshim/internal/hcs/v2"
	"github.com/Microsoft/hcsshim/internal/uvm"
)

// ProtectedPairRegions owns the communication lease and the two private
// attestation leases. The launch owner serializes all access and retains this
// object until every participant and native borrower has drained.
type ProtectedPairRegions struct {
	link, diode, workload     *ProtectedBacking
	diodeReady, workloadReady bool
}

// Acquire obtains three independent backings. Even on error, any earlier
// acquisitions remain owned by p and must be retired by the launch owner.
func (p *ProtectedPairRegions) Acquire(name string) error {
	var err error
	for _, spec := range []struct {
		backing **ProtectedBacking
		suffix  string
		bytes   uint64
	}{
		{&p.link, "-link", 32 << 20},
		{&p.diode, "-diode-ahv", 0x200000},
		{&p.workload, "-workload-ahv-snp", 0x202000},
	} {
		*spec.backing, err = NewProtectedBacking(name+spec.suffix, spec.bytes)
		if err != nil {
			return fmt.Errorf("acquire %s backing: %w", spec.suffix, err)
		}
	}
	return nil
}

// LinkSectionName returns the section that may be named by either endpoint.
// Acquire must have succeeded.
func (p *ProtectedPairRegions) LinkSectionName() string {
	return p.link.SectionName()
}

// participant returns the link and only the selected VM's attestation backing.
func (p *ProtectedPairRegions) participant(workload bool) [2]*ProtectedBacking {
	if workload {
		return [2]*ProtectedBacking{p.link, p.workload}
	}
	return [2]*ProtectedBacking{p.link, p.diode}
}

// Settings returns fresh startup settings and borrowed capabilities for one VM.
// The workload cannot import until both diode startup receipts have passed.
func (p *ProtectedPairRegions) Settings(workload bool) ([]uvm.LCOWSharedMemoryRegion, []hcsv2.OperationResource, error) {
	if workload && !p.diodeReady {
		return nil, nil, errors.New("paired workload Import requires confirmed diode startup")
	}
	var regions []uvm.LCOWSharedMemoryRegion
	var resources []hcsv2.OperationResource
	for i, m := range p.participant(workload) {
		mode := hcsschema.ProtectedSharedBackingBootstrap
		seal := i != 0 || workload
		purpose := hcsschema.ProtectedSharedPurposeAttestation
		if i == 0 {
			purpose = hcsschema.ProtectedSharedPurposeSibling
			if workload {
				mode = hcsschema.ProtectedSharedBackingImport
			}
		}
		r, err := m.Region(mode)
		if err != nil {
			return nil, nil, err
		}
		r.ProtectedSharedPurpose, r.SealBackingAfterInstall = purpose, &seal
		regions = append(regions, r)
		resources = append(resources, m.Resource())
	}
	return regions, resources, nil
}

// MarkCreateAttempt records both affected leases before native dispatch.
func (p *ProtectedPairRegions) MarkCreateAttempt(workload bool) {
	for _, m := range p.participant(workload) {
		m.MarkCreateAttempt()
	}
}

// MarkUnknown denies release of leases affected by unobservable participant work.
func (p *ProtectedPairRegions) MarkUnknown(workload bool) {
	for _, m := range p.participant(workload) {
		m.MarkUnknown()
	}
}

// ObserveStartup binds each receipt by section and purpose, retaining valid
// prefixes independently. A failed Start retains history, never admission
// authority. The returned byte GPA refers only to the sibling link.
func (p *ProtectedPairRegions) ObserveStartup(workload bool, settings []uvm.LCOWSharedMemoryRegion, receipts []hcsschema.SharedMemoryRegionInfo, failed bool) (uint64, error) {
	var result error
	if len(settings) != 2 || len(receipts) != len(settings) {
		p.MarkUnknown(workload)
		result = errors.New("unexpected number of paired startup regions")
	}
	var linkGPA uint64
	var ranges [2]struct{ base, end uint64 }
	for i, m := range p.participant(workload) {
		var setting *uvm.LCOWSharedMemoryRegion
		for i := range settings {
			if strings.EqualFold(settings[i].SectionName, m.SectionName()) {
				setting = &settings[i]
				break
			}
		}
		var found *hcsschema.SharedMemoryRegionInfo
		for i := range receipts {
			if strings.EqualFold(receipts[i].SectionName, m.SectionName()) {
				if found != nil {
					found = nil
					break
				}
				found = &receipts[i]
			}
		}
		var err error
		if found == nil || setting == nil {
			err = errors.New("missing or duplicate paired startup section")
		} else {
			var gpa uint64
			gpa, err = uvm.SharedMemoryByteGPA(found.GuestPhysicalAddress, int64(setting.Length))
			if err == nil {
				ranges[i].base, ranges[i].end = gpa, gpa+uint64(setting.Length)
			}
			err = errors.Join(err, m.observePairedStartup(*setting, found.ProtectedShared, failed))
			if m == p.link {
				linkGPA = gpa
			}
		}
		if err != nil || failed {
			m.MarkUnknown()
		}
		if err != nil {
			result = errors.Join(result, fmt.Errorf("%s: %w", m.SectionName(), err))
		}
	}
	if ranges[0].base < ranges[1].end && ranges[1].base < ranges[0].end {
		p.MarkUnknown(workload)
		result = errors.Join(result, errors.New("paired protected startup GPA ranges overlap"))
	}
	if result == nil && !failed {
		if workload {
			p.workloadReady = true
		} else {
			p.diodeReady = true
		}
	}
	return linkGPA, result
}

// AdmissionReady reports whether both VMs' startup policies were confirmed.
func (p *ProtectedPairRegions) AdmissionReady() bool {
	return p.diodeReady && p.workloadReady && !p.link.unknown && !p.diode.unknown && !p.workload.unknown
}

// LinkDiagnostics returns link history for existing launcher diagnostics.
func (p *ProtectedPairRegions) LinkDiagnostics() ProtectedBackingDiagnostics {
	if p.link == nil {
		return ProtectedBackingDiagnostics{}
	}
	return p.link.Diagnostics()
}

// Retire independently attempts each backing once its participants and
// borrowers have drained. A failure never skips another eligible backing.
func (p *ProtectedPairRegions) Retire(diodeDrained, workloadDrained bool, budget time.Duration) error {
	var result error
	for _, entry := range []struct {
		m       *ProtectedBacking
		drained bool
	}{
		{p.link, diodeDrained && workloadDrained},
		{p.diode, diodeDrained},
		{p.workload, workloadDrained},
	} {
		m := entry.m
		if m == nil {
			continue
		}
		var err error
		if m.unknown || (m.blocked && !entry.drained) {
			err = errors.New("protected lease is uncertain or participants have not drained")
		} else {
			ctx, cancel := context.WithTimeout(context.Background(), budget)
			err = m.BeginTeardown(ctx)
			if err == nil {
				err = m.Reclaim(ctx)
			}
			if err == nil {
				err = m.Release(ctx)
			}
			cancel()
		}
		if err != nil {
			h := m.Diagnostics()
			result = errors.Join(result, fmt.Errorf("retire %s lease=%d initialized=%d sealed=%d teardown=%d reclaimed=%d zero-verified-bytes=%d unknown=%t: %w",
				m.SectionName(), h.LeaseID, h.InitializedPages, h.SealedPages, h.TeardownPages,
				h.ReclaimedPages, h.ZeroVerifiedBytes, h.Unknown, err))
		}
	}
	return result
}
