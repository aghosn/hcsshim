//go:build windows

package uvm

import (
	"errors"
	"fmt"
	"io"
	"net"

	"github.com/Microsoft/go-winio"
	"github.com/Microsoft/go-winio/pkg/guid"
	"github.com/Microsoft/hcsshim/internal/diodecontrol"
	"github.com/Microsoft/hcsshim/internal/gcs"
	"github.com/Microsoft/hcsshim/internal/protocol/guestresource"
)

// ProtectedApplianceRelays owns the untransferred GCS listeners between
// diode Create and workload Import. The protected startup owner serializes
// binding, attachment and Close.
type ProtectedApplianceRelays struct {
	diode         *UtilityVM
	control, logs net.Listener
}

// BindProtectedApplianceRelays arms the fixed root endpoints before diode
// Start. The caller owns the time listener separately from GCS transfer.
func (uvm *UtilityVM) BindProtectedApplianceRelays() (*ProtectedApplianceRelays, net.Listener, error) {
	// Bind directly to the diode runtime ID, never a wildcard VM or workload.
	return uvm.bindProtectedApplianceRelays(func(address *winio.HvsockAddr) (net.Listener, error) {
		return winio.ListenHvsock(address)
	})
}

// bindProtectedApplianceRelays acquires only the non-management listeners.
// CreateLCOW already owns the management endpoint for the diode Start handshake.
func (uvm *UtilityVM) bindProtectedApplianceRelays(listen func(*winio.HvsockAddr) (net.Listener, error)) (*ProtectedApplianceRelays, net.Listener, error) {
	opts, ok := uvm.createOpts.(*OptionsLCOW)
	if !ok || opts.Appliance == nil || !opts.Appliance.ProtectedServices || !opts.Appliance.NativeStorageControl ||
		uvm.runtimeID == (guid.GUID{}) || uvm.applianceControlListener == nil || uvm.startInvoked.Load() {
		return nil, nil, errors.New("protected relay listeners require an unstarted protected appliance with management control")
	}
	relays := &ProtectedApplianceRelays{diode: uvm}
	// Scope all fixed root endpoints to the same runtime as management.
	bind := func(port uint32) (net.Listener, error) {
		return listen(&winio.HvsockAddr{VMID: uvm.runtimeID, ServiceID: winio.VsockServiceID(port)})
	}
	for _, entry := range []struct {
		port uint32
		dst  *net.Listener
	}{
		{guestresource.GCSRelayControlPort, &relays.control},
		{guestresource.GCSRelayLogPort, &relays.logs},
	} {
		listener, err := bind(entry.port)
		if err != nil {
			return nil, nil, errors.Join(fmt.Errorf("bind protected appliance relay %#x: %w", entry.port, err), relays.Close())
		}
		*entry.dst = listener
	}
	timesync, err := bind(diodecontrol.TimesyncPort)
	if err != nil {
		return nil, nil, errors.Join(fmt.Errorf("bind protected appliance timesync: %w", err), relays.Close())
	}
	return relays, timesync, nil
}

// Attach transfers the two prepared endpoints individually, preserving the
// workload's GCS and output owners. Close still owns any untransferred listener.
func (r *ProtectedApplianceRelays) Attach(workload *UtilityVM) error {
	if r.control == nil || r.logs == nil {
		return errors.New("protected appliance relay listeners are not available")
	}
	// The existing relay setup owns a listener as soon as its bind returns it.
	take := func(addr *winio.HvsockAddr) (net.Listener, error) {
		var source *net.Listener
		switch addr.ServiceID {
		case winio.VsockServiceID(guestresource.GCSRelayControlPort):
			source = &r.control
		case winio.VsockServiceID(guestresource.GCSRelayLogPort):
			source = &r.logs
		default:
			return nil, fmt.Errorf("unexpected protected relay address %s", addr)
		}
		listener := *source
		*source = nil
		return listener, nil
	}
	if err := workload.configureGCSRelay(r.diode, take); err != nil {
		return err
	}
	if err := workload.configureGCSLogRelay(r.diode, take); err != nil {
		return err
	}
	consume := workload.outputHandler
	// Close the one-way root leg when its existing workload log consumer
	// returns. This does not close or cancel the independent GCS session.
	workload.outputHandler = func(reader io.Reader) {
		if conn, ok := reader.(net.Conn); ok {
			defer conn.Close()
		}
		consume(reader)
	}
	return nil
}

// Close releases prepared listeners that have not moved to the workload.
func (r *ProtectedApplianceRelays) Close() error {
	var err error
	if r.control != nil {
		err = r.control.Close()
		r.control = nil
	}
	if r.logs != nil {
		err = errors.Join(err, r.logs.Close())
		r.logs = nil
	}
	return err
}

// ConfigureGCSRelay replaces the direct listener before workload boot. It does
// not change the VM that executes GCS requests or its independent file shares.
func (uvm *UtilityVM) ConfigureGCSRelay(diode *UtilityVM) error {
	return uvm.configureGCSRelay(diode, func(address *winio.HvsockAddr) (net.Listener, error) {
		return winio.ListenHvsock(address)
	})
}

func (uvm *UtilityVM) configureGCSRelay(diode *UtilityVM, listen func(*winio.HvsockAddr) (net.Listener, error)) error {
	if diode == nil || diode == uvm || uvm.OS() != "linux" || diode.OS() != "linux" ||
		uvm.gcListener == nil || uvm.startInvoked.Load() || uvm.gcIoListen != nil {
		return fmt.Errorf("GCS relay requires separate Linux guests and an unstarted workload with external GCS")
	}
	listener, err := listen(&winio.HvsockAddr{
		VMID: diode.runtimeID, ServiceID: winio.VsockServiceID(guestresource.GCSRelayControlPort),
	})
	if err != nil {
		return fmt.Errorf("create diode GCS relay listener: %w", err)
	}
	if err := uvm.gcListener.Close(); err != nil {
		_ = listener.Close()
		return fmt.Errorf("close direct workload GCS listener: %w", err)
	}
	uvm.gcListener = listener
	uvm.gcIoListen = gcs.HvsockIoListen(diode.runtimeID)
	uvm.gcIoPortStart = guestresource.GCSRelayIOPortStart
	return nil
}

// gcsLogRelayListener records the one-time transfer without changing the
// existing output acceptance and shutdown lifecycle.
type gcsLogRelayListener struct{ net.Listener }

// ConfigureGCSLogRelay retargets only the unstarted workload's output listener.
// Its handler, workload attribution and completion channel retain ownership.
func (uvm *UtilityVM) ConfigureGCSLogRelay(diode *UtilityVM) error {
	return uvm.configureGCSLogRelay(diode, func(address *winio.HvsockAddr) (net.Listener, error) {
		return winio.ListenHvsock(address)
	})
}

// configureGCSLogRelay implements ConfigureGCSLogRelay with an injectable bind.
// Failed binds or old-listener closure never publish the replacement.
func (uvm *UtilityVM) configureGCSLogRelay(diode *UtilityVM, listen func(*winio.HvsockAddr) (net.Listener, error)) error {
	_, configured := uvm.outputListener.(*gcsLogRelayListener)
	if diode == nil || diode == uvm || uvm.OS() != "linux" || diode.OS() != "linux" ||
		uvm.startInvoked.Load() || configured || uvm.outputListener == nil ||
		uvm.outputHandler == nil || uvm.outputProcessingDone == nil {
		return fmt.Errorf("GCS log relay requires separate Linux guests and an unstarted workload with configured output")
	}
	listener, err := listen(&winio.HvsockAddr{
		VMID: diode.runtimeID, ServiceID: winio.VsockServiceID(guestresource.GCSRelayLogPort),
	})
	if err != nil {
		return fmt.Errorf("create diode GCS log relay listener: %w", err)
	}
	if err := uvm.outputListener.Close(); err != nil {
		_ = listener.Close()
		return fmt.Errorf("close direct workload output listener: %w", err)
	}
	uvm.outputListener = &gcsLogRelayListener{listener}
	return nil
}
