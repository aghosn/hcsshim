//go:build windows

package sibling

import (
	"context"
	"errors"
	"net"
	"path/filepath"

	"github.com/Microsoft/hcsshim/internal/cow"
	"github.com/Microsoft/hcsshim/internal/log"
	"github.com/Microsoft/hcsshim/internal/uvm"
)

type shellGuest struct {
	name string
	vm   *uvm.UtilityVM // nil is host control only, never a guest shell.
}

// pairShellGuests keeps the existing role-specific host control addresses.
// The protected appliance exposes diode seals there, not a diode shell.
func pairShellGuests(pair *Pair) []shellGuest {
	guests := []shellGuest{{"workload", pair.Workload}}
	if pair.Diode != nil && !pair.unikraft {
		guests = append(guests, shellGuest{"diode", pair.Diode})
	} else if pair.IsProtected() && pair.protected.fullUnikraft() {
		guests = append(guests, shellGuest{name: "diode"})
	}
	return guests
}

func startPairShells(pair *Pair, directory string) (*ShellServer, error) {
	vms := map[string]string{"workload": pair.Workload.ID()}
	if pair.Diode != nil {
		vms["diode"] = pair.Diode.ID()
	}
	session, err := NewControlSession(filepath.Join(directory, ControlSessionFilename), ControlOwnerContainerd, vms)
	if err != nil {
		return nil, err
	}
	var endpoints []ShellEndpoint
	for _, peer := range pairShellGuests(pair) {
		endpoints = append(endpoints, ShellEndpoint{
			Name: peer.name,
			Serve: func(ctx context.Context, conn net.Conn) {
				servePairShellControl(ctx, peer.vm, peer.name, conn, pair.IsProtected(),
					func(mask uint64) (string, error) { return pair.SealPartition(peer.name, mask) })
			},
		})
	}
	server, err := NewShellServer(context.Background(), session, endpoints, nil)
	if err != nil {
		return nil, errors.Join(err, session.Close())
	}
	pair.controlSession = session
	return server, nil
}

// servePairShellControl dispatches the fixed host control before any guest shell
// work. Native ownership is fenced by Pair, not by ordinary terminal drainage.
func servePairShellControl(ctx context.Context, vm *uvm.UtilityVM, name string, conn net.Conn, protected bool, seal PartitionSealCallback) {
	if !protected {
		seal = nil
	}
	var host cow.ProcessHost
	if vm != nil {
		host = vm
	}
	if err := ServeShellSession(ctx, host, conn, ShellSessionOptions{
		Name: name, Directory: "/", ToolsDirectory: "/run/sibling-exec", Seal: seal,
	}); err != nil {
		log.G(ctx).WithError(err).Debug("sibling shell session ended")
	}
}
