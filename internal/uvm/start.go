//go:build windows

package uvm

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/Microsoft/hcsshim/internal/gcs"
	"github.com/Microsoft/hcsshim/internal/gcs/prot"
	"github.com/Microsoft/hcsshim/internal/guestpath"
	"github.com/Microsoft/hcsshim/internal/hcs/schema1"
	hcsschema "github.com/Microsoft/hcsshim/internal/hcs/schema2"
	"github.com/Microsoft/hcsshim/internal/log"
	"github.com/Microsoft/hcsshim/internal/logfields"
	"github.com/Microsoft/hcsshim/internal/protocol/guestrequest"
	"github.com/Microsoft/hcsshim/internal/protocol/guestresource"
	"github.com/Microsoft/hcsshim/internal/timeout"
	"github.com/Microsoft/hcsshim/internal/uvm/scsi"
	"github.com/Microsoft/hcsshim/internal/vm/vmutils"

	"golang.org/x/net/netutil"
	"golang.org/x/sync/errgroup"
)

// When using an external GCS connection it is necessary to send a ModifySettings request
// for HvSocket so that the GCS can setup some registry keys that are required for running
// containers inside the UVM. In non external GCS connection scenarios this is done by the
// HCS immediately after the GCS connection is done. Since, we are using the external GCS
// connection we should do that setup here after we connect with the GCS.
// This only applies for WCOW
func (uvm *UtilityVM) configureHvSocketForGCS(ctx context.Context) (err error) {
	if uvm.OS() != "windows" {
		return nil
	}

	hvsocketAddress := &hcsschema.HvSocketAddress{
		LocalAddress:  uvm.runtimeID.String(),
		ParentAddress: prot.WindowsGcsHvHostID.String(),
	}

	conSetupReq := &hcsschema.ModifySettingRequest{
		GuestRequest: guestrequest.ModificationRequest{
			RequestType:  guestrequest.RequestTypeUpdate,
			ResourceType: guestresource.ResourceTypeHvSocket,
			Settings:     hvsocketAddress,
		},
	}

	if err = uvm.modify(ctx, conSetupReq); err != nil {
		return fmt.Errorf("failed to configure HVSOCK for external GCS: %w", err)
	}

	return nil
}

// Start synchronously starts the utility VM.
func (uvm *UtilityVM) Start(ctx context.Context) (err error) {
	return uvm.start(ctx, timeout.GCSConnectionTimeout)
}

// DisableBootEntropy closes the selected protected workload's boot entropy
// listener before Start. The caller must serialize access to the unstarted VM.
func (uvm *UtilityVM) DisableBootEntropy(ctx context.Context) error {
	if uvm == nil {
		return errors.New("utility VM is required")
	}
	if uvm.startInvoked.Load() {
		return errors.New("boot entropy cannot be disabled after Start")
	}
	opts, ok := uvm.createOpts.(*OptionsLCOW)
	if !ok || uvm.operatingSystem != "linux" || opts.ConfidentialLCOWOptions == nil || !opts.SiblingRoot ||
		len(opts.SharedMemoryRegions) != 1 ||
		ValidateProtectedSharedRegion(opts.SharedMemoryRegions[0]) != nil ||
		opts.SharedMemoryRegions[0].ProtectedSharedBackingMode != hcsschema.ProtectedSharedBackingImport ||
		len(opts.SiblingCommunicationEndpoints) != 1 ||
		opts.SiblingCommunicationEndpoints[0].Role != hcsschema.SiblingCommunicationEndpointRoleWorkload {
		return errors.New("boot entropy disablement requires a protected sibling-root workload")
	}
	if uvm.entropyListener == nil {
		return errors.New("boot entropy listener is missing or already disabled")
	}
	if err := uvm.entropyListener.Close(); err != nil {
		return fmt.Errorf("close boot entropy listener: %w", err)
	}
	uvm.entropyListener = nil
	log.G(ctx).WithField(logfields.UVMID, uvm.id).Info("intentionally disabled protected workload boot entropy")
	return nil
}

// StartWithGCSConnectionTimeout starts through the same core as Start with a
// positive per-call connection budget. It never changes the process default;
// an earlier parent deadline or cancellation still wins.
func (uvm *UtilityVM) StartWithGCSConnectionTimeout(ctx context.Context, connectionTimeout time.Duration) error {
	if connectionTimeout <= 0 {
		return fmt.Errorf("GCS connection timeout must be positive: %s", connectionTimeout)
	}
	return uvm.start(ctx, connectionTimeout)
}

// StartWithNativeStartCompletion invokes nativeComplete synchronously after HCS
// Start returns, before waiting for entropy/output connections or GCS bootstrap.
// The callback may observe native receipts and return an error to abort bootstrap;
// it cannot mask a native Start error. VM resources must remain open until this
// method returns, even if protected backing is released after the callback.
func (uvm *UtilityVM) StartWithNativeStartCompletion(ctx context.Context, connectionTimeout time.Duration, nativeComplete func(context.Context, error) error) error {
	if connectionTimeout <= 0 {
		return fmt.Errorf("GCS connection timeout must be positive: %s", connectionTimeout)
	}
	if nativeComplete == nil {
		return fmt.Errorf("native Start completion callback is required")
	}
	return uvm.startWithNativeStartCompletion(ctx, connectionTimeout, nativeComplete, false)
}

// StartProtectedApplianceWithNativeStartCompletion starts the Unikraft diode
// with protected services. The shim checks the HCS installation receipt here,
// but calls FinishProtectedApplianceStorage only after starting the workload:
// the diode needs the sibling connection to report its boot disk export.
func (uvm *UtilityVM) StartProtectedApplianceWithNativeStartCompletion(ctx context.Context, connectionTimeout time.Duration, nativeComplete func(context.Context, error) error) error {
	opts, ok := uvm.createOpts.(*OptionsLCOW)
	if !ok || opts.Appliance == nil || !opts.Appliance.ProtectedServices ||
		!opts.Appliance.NativeStorageControl || uvm.applianceControlListener == nil ||
		uvm.gcListener != nil || uvm.entropyListener != nil || uvm.outputListener != nil ||
		uvm.startInvoked.Load() || connectionTimeout <= 0 || nativeComplete == nil {
		return errors.New("deferred storage handshake requires an unstarted protected appliance, its management listener and a native receipt callback")
	}
	return uvm.startWithNativeStartCompletion(ctx, connectionTimeout, nativeComplete, true)
}

// gcsBootstrapContext bounds Start's native/GCS bootstrap without detaching it
// from its parent. Termination continues to use the original parent context.
func gcsBootstrapContext(parent context.Context, connectionTimeout time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(parent, connectionTimeout)
}

// start is the shared production core for Start and its per-call timeout entry.
// Both paths retain identical entropy, output, termination and borrower joins.
func (uvm *UtilityVM) start(ctx context.Context, connectionTimeout time.Duration) (err error) {
	return uvm.startWithNativeStartCompletion(ctx, connectionTimeout, nil, false)
}

func (uvm *UtilityVM) startWithNativeStartCompletion(ctx context.Context, connectionTimeout time.Duration, nativeComplete func(context.Context, error) error, deferApplianceStorage bool) (err error) {
	uvm.startInvoked.Store(true)
	// save parent context, without timeout to use in terminate
	pCtx := ctx
	ctx, cancel := gcsBootstrapContext(pCtx, connectionTimeout)
	log.G(ctx).Debugf("using gcs connection timeout: %s\n", connectionTimeout)

	g, gctx := errgroup.WithContext(ctx)
	defer func() {
		_ = g.Wait()
	}()
	defer cancel()

	// create exitCh ahead of time to prevent race conditions between writing
	// initalizing the channel and waiting on it during acceptAndClose
	uvm.exitCh = make(chan struct{})

	e := log.G(ctx).WithField(logfields.UVMID, uvm.id)

	// log errors in the the wait groups, since if multiple go routines return an error,
	// theres no guarantee on which will be returned.

	// Prepare to provide entropy to the init process in the background. This
	// must be done in a goroutine since, when using the internal bridge, the
	// call to Start() will block until the GCS launches, and this cannot occur
	// until the host accepts and closes the entropy connection.
	if uvm.entropyListener != nil {
		g.Go(func() error {
			conn, err := uvm.accept(gctx, uvm.entropyListener, true)
			uvm.entropyListener = nil
			if err != nil {
				e.WithError(err).Error("failed to connect to entropy socket")
				return fmt.Errorf("failed to connect to entropy socket: %w", err)
			}
			defer conn.Close()
			_, err = io.CopyN(conn, rand.Reader, vmutils.LinuxEntropyBytes)
			if err != nil {
				e.WithError(err).Error("failed to write entropy")
				return fmt.Errorf("failed to write entropy: %w", err)
			}
			return nil
		})
	}

	if uvm.outputListener != nil {
		switch uvm.operatingSystem {
		case "windows":
			// Windows specific handling
			// For windows, the Listener can recieve a connection later, so we
			// start the output handler in a goroutine with a non-timeout context.
			// This allows the output handler to run independently of the UVM Create's
			// lifecycle. The approach potentially allows to wait for reconnections too,
			// while limiting the number of concurrent connections to 1.
			// This is useful for the case when logging service is restarted.
			go func() {
				var wg sync.WaitGroup
				uvm.outputListener = netutil.LimitListener(uvm.outputListener, 1)
				for {
					conn, err := uvm.accept(context.WithoutCancel(ctx), uvm.outputListener, false)
					if err != nil {
						e.WithError(err).Error("failed to connect to log socket")
						break
					}
					wg.Add(1)
					go func() {
						defer wg.Done()
						e.Info("uvm output handler starting")
						uvm.outputHandler(conn)
					}()
					e.Info("uvm output handler finished")
				}
				wg.Wait()
				if _, ok := <-uvm.outputProcessingDone; ok {
					close(uvm.outputProcessingDone)
				}
			}()
		default:
			// Default handling
			g.Go(func() error {
				conn, err := uvm.accept(gctx, uvm.outputListener, true)
				uvm.outputListener = nil
				if err != nil {
					e.WithError(err).Error("failed to connect to log socket")
					close(uvm.outputProcessingDone)
					return fmt.Errorf("failed to connect to log socket: %w", err)
				}
				go func() {
					e.Trace("uvm output handler starting")
					uvm.outputHandler(conn)
					close(uvm.outputProcessingDone)
					e.Debug("uvm output handler finished")
				}()
				return nil
			})
		}
	}

	err = uvm.hcsSystem.Start(ctx)
	if err == nil && !deferApplianceStorage {
		defer func() {
			if err != nil {
				// Use the parent so the connection budget cannot shorten the
				// termination operation's own timeout.
				_ = uvm.hcsSystem.Terminate(pCtx)
				_ = uvm.hcsSystem.WaitCtx(pCtx)
			}
		}()
	}
	if nativeComplete != nil {
		err = errors.Join(err, nativeComplete(ctx, err))
	}
	if err != nil {
		return err
	}

	// Start waiting on the utility VM.
	go func() {
		// the original context may have timeout or propagate a cancellation
		// copy the original to prevent it affecting the background wait go routine
		cCtx := context.WithoutCancel(pCtx)
		err := uvm.hcsSystem.WaitCtx(cCtx)
		if err == nil {
			err = uvm.hcsSystem.ExitError()
		}
		uvm.exitErr = err
		close(uvm.exitCh)
	}()

	// Collect any errors from writing entropy or establishing the log
	// connection.
	if err = g.Wait(); err != nil {
		return err
	}

	if opts, ok := uvm.createOpts.(*OptionsLCOW); ok && opts.Appliance != nil {
		if deferApplianceStorage {
			// The protected owner retains the listener and owns termination.
			// Guest storage cannot connect until both native Starts succeed.
			return nil
		}
		return uvm.startApplianceStorage(ctx, opts.Appliance)
	}

	if uvm.gcListener != nil {
		// Accept the GCS connection.
		conn, err := uvm.accept(ctx, uvm.gcListener, true)
		uvm.gcListener = nil
		if err != nil {
			return fmt.Errorf("failed to connect to GCS: %w", err)
		}

		var initGuestState *gcs.InitialGuestState
		if uvm.OS() == "windows" {
			// Default to setting the time zone in the UVM to the hosts time zone unless the client asked to avoid this behavior. If so, assign
			// to UTC.
			if uvm.noInheritHostTimezone {
				initGuestState = &gcs.InitialGuestState{
					Timezone: utcTimezone,
				}
			} else {
				tz, err := getTimezone()
				if err != nil {
					return err
				}
				initGuestState = &gcs.InitialGuestState{
					Timezone: tz,
				}
			}
		}
		// Start the GCS protocol.
		gcc := &gcs.GuestConnectionConfig{
			Conn:           conn,
			Log:            e,
			IoListen:       gcs.HvsockIoListen(uvm.runtimeID),
			InitGuestState: initGuestState,
		}
		if uvm.gcIoListen != nil {
			gcc.IoListen = uvm.gcIoListen
		}
		uvm.gc, err = gcc.Connect(ctx, true)
		if err != nil {
			return err
		}
		if uvm.gcIoPortStart != 0 {
			uvm.gc.SetNextPort(uvm.gcIoPortStart)
		}
		uvm.guestCaps = uvm.gc.Capabilities()
		uvm.protocol = uvm.gc.Protocol()

		// initial setup required for external GCS connection
		if err = uvm.configureHvSocketForGCS(ctx); err != nil {
			return fmt.Errorf("failed to do initial GCS setup: %w", err)
		}
	} else {
		// Cache the guest connection properties.
		properties, err := uvm.hcsSystem.Properties(ctx, schema1.PropertyTypeGuestConnection)
		if err != nil {
			return err
		}
		uvm.guestCaps = &gcs.WCOWGuestDefinedCapabilities{GuestDefinedCapabilities: properties.GuestConnectionInfo.GuestDefinedCapabilities}
		uvm.protocol = properties.GuestConnectionInfo.ProtocolVersion
	}

	// Initialize the SCSIManager.
	var gb scsi.GuestBackend
	if uvm.gc != nil {
		gb = scsi.NewBridgeGuestBackend(uvm.gc, uvm.OS())
	} else {
		gb = scsi.NewHCSGuestBackend(uvm.hcsSystem, uvm.OS())
	}
	guestMountFmt := guestpath.WCOWGlobalScsiMountPrefixFmt
	if uvm.OS() == "linux" {
		guestMountFmt = guestpath.LCOWGlobalScsiMountPrefixFmt
	}
	mgr, err := scsi.NewManager(
		scsi.NewHCSHostBackend(uvm.hcsSystem),
		gb,
		int(uvm.scsiControllerCount),
		64, // LUNs per controller, fixed by Hyper-V.
		guestMountFmt,
		uvm.reservedSCSISlots)
	if err != nil {
		return fmt.Errorf("creating scsi manager: %w", err)
	}
	uvm.SCSIManager = mgr

	if uvm.HasConfidentialPolicy() {
		var policy, enforcer, referenceInfoFileRoot, referenceInfoFilePath, hashEnvelopeReferenceInfoFilePath string
		if uvm.OS() == "linux" {
			policy = uvm.createOpts.(*OptionsLCOW).SecurityPolicy
			enforcer = uvm.createOpts.(*OptionsLCOW).SecurityPolicyEnforcer
			referenceInfoFilePath = uvm.createOpts.(*OptionsLCOW).UVMReferenceInfoFile
			hashEnvelopeReferenceInfoFilePath = uvm.createOpts.(*OptionsLCOW).UVMHashEnvelopeReferenceInfoFile
			referenceInfoFileRoot = vmutils.DefaultLCOWOSBootFilesPath()
		} else if uvm.OS() == "windows" {
			policy = uvm.createOpts.(*OptionsWCOW).SecurityPolicy
			enforcer = uvm.createOpts.(*OptionsWCOW).SecurityPolicyEnforcer
			referenceInfoFilePath = uvm.createOpts.(*OptionsWCOW).UVMReferenceInfoFile
			hashEnvelopeReferenceInfoFilePath = uvm.createOpts.(*OptionsWCOW).UVMHashEnvelopeReferenceInfoFile
		}
		copts := []ConfidentialUVMOpt{
			WithSecurityPolicy(policy),
			WithSecurityPolicyEnforcer(enforcer),
			WithUVMReferenceInfo(referenceInfoFileRoot, referenceInfoFilePath),
			WithUVMHashEnvelopeReferenceInfo(referenceInfoFileRoot, hashEnvelopeReferenceInfoFilePath),
		}
		if err := uvm.SetConfidentialUVMOptions(ctx, copts...); err != nil {
			return err
		}
	}

	if uvm.OS() == "windows" && uvm.logForwardingEnabled {
		// If the UVM is Windows and log forwarding is enabled, set the log sources
		// and start the log forwarding service.
		//
		// For confidential (CWCOW) UVMs, a failure here may be a policy
		// violation (e.g. log_provider denied by the rego). In that case we
		// must fail-close: return the error so the deferred
		// uvm.hcsSystem.Terminate above tears the UVM down rather than
		// leaving it half-initialised with a known-violating log
		// configuration. For non-confidential WCOW, log-forwarding is
		// best-effort (transient ETW issues, missing providers, etc. must
		// not abort UVM start), so preserve the original log-and-continue
		// behaviour.
		failClose := uvm.HasConfidentialPolicy()
		if err := uvm.SetLogSources(ctx); err != nil {
			e.WithError(err).Error("failed to set log sources")
			if failClose {
				return fmt.Errorf("failed to set log sources: %w", err)
			}
		}
		if err := uvm.StartLogForwarding(ctx); err != nil {
			e.WithError(err).Error("failed to start log forwarding")
			if failClose {
				return fmt.Errorf("failed to start log forwarding: %w", err)
			}
		}
	}

	return nil
}

// accept accepts a connection and then closes a listener. If the
// context becomes done or the utility VM terminates, the operation will be
// cancelled (but the listener will still be closed).
func (uvm *UtilityVM) accept(ctx context.Context, l net.Listener, closeListener bool) (net.Conn, error) {
	var conn net.Conn
	ch := make(chan error)
	go func() {
		var err error
		conn, err = l.Accept()
		ch <- err
	}()
	select {
	case err := <-ch:
		if closeListener {
			l.Close()
		}
		return conn, err
	case <-ctx.Done():
	case <-uvm.exitCh:
	}
	l.Close()
	err := <-ch
	if err == nil {
		return conn, err
	}
	// Prefer context error to VM error to accept error in order to return the
	// most useful error.
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if uvm.exitErr != nil {
		return nil, uvm.exitErr
	}
	return nil, err
}
