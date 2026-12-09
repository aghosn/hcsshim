//go:build windows

package main

import (
	"testing"

	"github.com/urfave/cli"
)

func testLaunchOptions(t *testing.T, c *cli.Context) *launchOptions {
	t.Helper()
	options := snapshotLaunchOptions(c)
	if options.Count > 0 {
		var err error
		options.Resources, err = normalizeVMResources(c)
		if err != nil {
			t.Fatal(err)
		}
	}
	return options
}
