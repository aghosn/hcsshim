//go:build windows

package main

import (
	"strings"
	"testing"

	"github.com/urfave/cli"
)

func TestLCOWGenericTransportHelp(t *testing.T) {
	var output strings.Builder
	command := lcowCommand
	command.Action = func(*cli.Context) error {
		t.Fatal("help dispatched native operations")
		return nil
	}
	app := cli.NewApp()
	app.Writer, app.ErrWriter = &output, &output
	app.Commands = []cli.Command{command}
	if err := app.Run([]string{"uvmboot", "lcow", "--help"}); err != nil {
		t.Fatal(err)
	}
	help := output.String()
	if !strings.Contains(help, "--sibling-vsock-only") ||
		strings.Contains(help, "--sibling-vsock-only value") ||
		strings.Contains(strings.ToLower(help), "openshell") {
		t.Fatalf("unexpected generic transport help:\n%s", help)
	}
}

func TestSiblingVsockOnlyValidation(t *testing.T) {
	oldGCS := useGCS
	t.Cleanup(func() { useGCS = oldGCS })
	useGCS = true
	base := []string{"--" + siblingVsockOnlyArgName, "--" + sharedMemoryTwoUVMArgName,
		"--" + siblingInteractiveArgName, "--" + sharedMemoryGuestModuleArgName, "mapper.ko",
		"--" + siblingBusGuestModuleArgName, "bus.ko"}
	for _, tc := range []struct {
		name string
		args []string
		gcs  bool
		pair bool
		want string
	}{
		{name: "transport", gcs: true, pair: true},
		{name: "caller command", args: []string{"--exec", "echo ready"}, gcs: true, pair: true},
		{name: "caller file and share", args: []string{"--exec-file", "setup.sh", "--share", "bundle,/run/bundle"}, gcs: true, pair: true},
		{name: "storage", args: []string{"--" + siblingStorageBackendsArgName, "storage.json", "--" + siblingStorageRootArgName}, gcs: true, pair: true},
		{name: "no GCS", pair: true, want: "requires"},
		{name: "not parallel pair", gcs: true, want: "requires"},
		{name: "not interactive", args: []string{"--" + siblingInteractiveArgName + "=false"}, gcs: true, pair: true, want: "requires"},
		{name: "no bus", args: []string{"--" + siblingBusGuestModuleArgName, ""}, gcs: true, pair: true, want: "requires"},
		{name: "relay", args: []string{"--" + siblingGCSRelayArgName}, gcs: true, pair: true, want: "incompatible"},
		{name: "mapping only", args: []string{"--" + sharedMemoryMappingOnlyArgName}, gcs: true, pair: true, want: "incompatible"},
		{name: "tests", args: []string{"--" + siblingTestsArgName, "host"}, gcs: true, pair: true, want: "incompatible"},
		{name: "appliance", args: []string{"--" + unikraftPackageArgName, "package"}, gcs: true, pair: true, want: "incompatible"},
		{name: "protected", args: []string{"--" + protectedSharedMemoryArgName}, gcs: true, pair: true, want: "incompatible"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			useGCS = tc.gcs
			c := lcowTestContext(t, append(append([]string{}, base...), tc.args...)...)
			if tc.pair {
				if err := c.GlobalSet(countArgName, "2"); err != nil {
					t.Fatal(err)
				}
				if err := c.GlobalSet(parallelArgName, "2"); err != nil {
					t.Fatal(err)
				}
			}
			err := validateSiblingVsockOnly(testLaunchOptions(t, c))
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
		})
	}
}

func TestSiblingVsockTransportBoundary(t *testing.T) {
	for _, role := range []string{diodeRole, workloadRole} {
		for _, uplink := range []*diodeUplink{nil, {address: "192.0.2.2/24", gateway: "192.0.2.1"}} {
			command, err := siblingVsockGuestCommand("/run/bus.ko", role, uplink, []string{"192.0.2.53"})
			if role == workloadRole && uplink != nil {
				if err == nil {
					t.Fatal("accepted workload uplink")
				}
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			for _, required := range []string{"hv_sock", "local CID mismatch",
				"export UVMBOOT_SIBLING_ROLE=" + shellSingleQuote(siblingRoleName(role))} {
				if !strings.Contains(command, required) {
					t.Fatalf("missing %q in %s", required, command)
				}
			}
			for _, forbidden := range []string{"diode_netvsp", "hv_netvsc", "iptables", "MASQUERADE",
				"ip_forward", "10.200.", "tar -", "127.0.0.53", "openshell"} {
				if strings.Contains(command, forbidden) {
					t.Fatalf("transport contains %q", forbidden)
				}
			}
			if uplink == nil && strings.Contains(command, "ip ") {
				t.Fatal("socket-only setup configured IP without an uplink")
			}
			if uplink != nil && (!strings.Contains(command, "ip route add default") ||
				!strings.Contains(command, "192.0.2.53")) {
				t.Fatal("diode uplink lost routing or DNS")
			}
		}
	}
	if _, err := siblingVsockGuestCommand("bus.ko", "unknown", nil, nil); err == nil {
		t.Fatal("accepted unknown role")
	}
	if _, err := siblingVsockGuestCommand("bus.ko", diodeRole, &diodeUplink{}, nil); err == nil {
		t.Fatal("accepted uplink without DNS")
	}
}
