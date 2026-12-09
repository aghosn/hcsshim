//go:build windows

package main

import (
	"fmt"
)

func validateSiblingVsockOnly(c *launchOptions) error {
	if !c.SiblingVsockOnly {
		return nil
	}
	if !c.GCS || c.Count != 2 || c.Parallel != 2 ||
		!c.SharedMemoryTwoUVM || !c.SiblingInteractive ||
		c.SharedMemoryGuestModule == "" || c.SiblingBusGuestModule == "" {
		return fmt.Errorf("--%s requires --gcs, two parallel interactive sibling VMs and both guest modules", siblingVsockOnlyArgName)
	}
	for _, name := range []string{
		protectedSharedMemoryArgName, unikraftPackageArgName, siblingGCSRelayArgName,
		sharedMemoryMappingOnlyArgName, sharedMemoryGuestInventoryArgName,
		baselineNICArgName, baselinePairArgName, siblingTestsArgName,
	} {
		if c.isSet(name) {
			return fmt.Errorf("--%s is incompatible with --%s", siblingVsockOnlyArgName, name)
		}
	}
	return nil
}

func siblingVsockGuestCommand(busModule, role string, uplink *diodeUplink, dns []string) (string, error) {
	if role != diodeRole && role != workloadRole {
		return "", fmt.Errorf("unsupported sibling role %q", role)
	}
	if uplink != nil && role != diodeRole {
		return "", fmt.Errorf("sibling uplink is available on the diode only")
	}
	setup := "set -eu; " + siblingBusLoadCommand(busModule) +
		siblingInstanceCommand() + siblingVsockReadyCommand(role) +
		"mkdir -p /run/dtb-exec; "
	if uplink != nil {
		if len(dns) == 0 {
			return "", fmt.Errorf("sibling diode uplink requires DNS servers")
		}
		setup += "ip link set lo up; " +
			guestWaitFor("up=; for n in /sys/class/net/*; do n=${n##*/}; "+
				"[ -e /sys/class/net/$n/device ] && up=$n; done; [ -n \"$up\" ]", "uplink NIC") +
			"ip addr add " + shellSingleQuote(uplink.address) + " dev \"$up\"; " +
			"ip link set \"$up\" up; ip route add default via " + shellSingleQuote(uplink.gateway) + " dev \"$up\"; " +
			(siblingNetConfig{dns: dns}).commandDNS() + "; "
	}
	return setup + "export UVMBOOT_SIBLING_ROLE=" + shellSingleQuote(siblingRoleName(role)), nil
}
