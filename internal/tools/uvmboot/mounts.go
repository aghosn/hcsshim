//go:build windows

package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/sirupsen/logrus"
	"github.com/urfave/cli"

	"github.com/Microsoft/hcsshim/internal/log"
	"github.com/Microsoft/hcsshim/internal/uvm"
	"github.com/Microsoft/hcsshim/internal/uvm/scsi"
)

func mountSCSI(ctx context.Context, c *cli.Context, vm *uvm.UtilityVM) error {
	return mountSCSIEntries(ctx, parseMounts(ctx, c, scsiMountsArgName), vm)
}

func mountSCSIEntries(ctx context.Context, mounts []mount, vm *uvm.UtilityVM) error {
	for _, m := range mounts {
		if m.guest != "" {
			return fmt.Errorf("scsi mount %s: guest path must be empty", m.host)
		}
		mount, err := vm.SCSIManager.AddVirtualDisk(
			ctx,
			m.host,
			!m.writable,
			vm.ID(),
			"",
			&scsi.MountConfig{},
		)
		if err != nil {
			return fmt.Errorf("could not mount disk %s: %w", m.host, err)
		}
		log.G(ctx).WithFields(logrus.Fields{
			"host":     m.host,
			"guest":    mount.GuestPath(),
			"writable": m.writable,
		}).Info("Mounted SCSI disk")
	}

	return nil
}

func shareFiles(ctx context.Context, c *cli.Context, vm *uvm.UtilityVM) error {
	switch os := vm.OS(); os {
	case "linux":
		return shareFilesLCOW(ctx, c, vm)
	default:
		return fmt.Errorf("file shares are not supported for %s UVMs", os)
	}
}

func shareFilesLCOW(ctx context.Context, c *cli.Context, vm *uvm.UtilityVM) error {
	return shareFileEntriesLCOW(ctx, parseMounts(ctx, c, shareFilesArgName), vm)
}

func shareFileEntriesLCOW(ctx context.Context, shares []mount, vm *uvm.UtilityVM) error {
	for _, s := range shares {
		if s.guest == "" {
			return fmt.Errorf("file shares %q has invalid quest destination: %q", s.host, s.guest)
		}

		if err := vm.Share(ctx, s.host, s.guest, !s.writable); err != nil {
			return fmt.Errorf("could not share file or directory %s: %w", s.host, err)
		}
		log.G(ctx).WithFields(logrus.Fields{
			"host":     s.host,
			"guest":    s.guest,
			"writable": s.writable,
		}).Debug("Shared path")
	}

	return nil
}

func mountVPMem(ctx context.Context, c *cli.Context, vm *uvm.UtilityVM) error {
	if !c.IsSet(vpmemMountsArgName) {
		return nil
	}
	return mountVPMemEntries(ctx, c.StringSlice(vpmemMountsArgName), vm)
}

func mountVPMemEntries(ctx context.Context, paths []string, vm *uvm.UtilityVM) error {
	for _, p := range paths {
		if _, err := vm.AddVPMem(ctx, p); err != nil {
			return fmt.Errorf("could not mount VPMem device: %w", err)
		}
	}
	return nil
}

type mount struct {
	host     string
	guest    string
	writable bool
}

// parseMounts parses the mounts from the [cli.StringSliceFlag] specified by `name`.
func parseMounts(ctx context.Context, c *cli.Context, name string) []mount {
	if !c.IsSet(name) {
		return nil
	}

	ss := c.StringSlice(name)
	ms := make([]mount, 0, len(ss))
	for _, s := range ss {
		entry := log.G(ctx).WithField("flag-value", s)

		if m, err := mountFromString(s); err != nil {
			entry.WithError(err).Warnf("invald %s flag value", name)
		} else {
			entry.Debugf("parsed %s flag", name)
			ms = append(ms, m)
		}
	}

	return ms
}

func mountFromString(s string) (m mount, _ error) {
	ps := strings.Split(s, ",")

	l := len(ps)
	if l == 0 { // shouldn't happen, but just in case
		return m, fmt.Errorf("could not parse string %q", s)
	}

	if l > 3 {
		return m, fmt.Errorf("too many parts in %q", s)
	}

	m.host = ps[0]

	if l >= 2 {
		m.guest = ps[1]
	}

	if l == 3 && strings.ToLower(ps[2]) == "w" {
		m.writable = true
	}

	return m, nil
}
