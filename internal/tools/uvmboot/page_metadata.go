//go:build windows

package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const pageMetadataOutputArgName = "page-metadata-output"
const pageMetadataCollector = "collect-page-metadata.sh"
const pageMetadataGuestResults = "/run/page-metadata-results"

func validatePageMetadataRoot(root string) error {
	if !filepath.IsAbs(root) || strings.HasPrefix(root, `\\`) {
		return fmt.Errorf("page metadata output must be an existing local absolute directory")
	}
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("page metadata output must be an existing directory, not a link: %s", root)
	}
	return nil
}

func newPageMetadataOutput(root string) (string, error) {
	if err := validatePageMetadataRoot(root); err != nil {
		return "", err
	}
	run, err := os.MkdirTemp(root, "page-metadata-")
	if err != nil {
		return "", err
	}
	for _, role := range []string{"diode", "workload"} {
		path := filepath.Join(run, role)
		if err := os.Mkdir(path, 0700); err != nil {
			return "", err
		}
		if err := os.WriteFile(filepath.Join(path, "run.txt"),
			[]byte("run="+filepath.Base(run)+"\nrole="+role+"\n"), 0600); err != nil {
			return "", err
		}
		fmt.Printf("page metadata results: role=%s host=%s guest=%s\n", role, path, pageMetadataGuestResults)
	}
	return run, nil
}

// preparePageMetadataOutput isolates opt-in results for standalone Linux pairs,
// including relayed GCS. The writable diagnostic share remains direct to the host.
func preparePageMetadataOutput(c *launchOptions) error {
	if err := validatePageMetadataOptions(c); err != nil {
		return err
	}
	if !c.isSet(pageMetadataOutputArgName) {
		return nil
	}
	run, err := newPageMetadataOutput(c.PageMetadataOutput)
	if err != nil {
		return err
	}
	c.PageMetadataOutput = run
	return nil
}

func validatePageMetadataOptions(c *launchOptions) error {
	if !c.isSet(pageMetadataOutputArgName) {
		return nil
	}
	if !c.GCS || !c.SiblingInteractive || !c.SiblingDiodeUplink ||
		c.Count != 2 || c.Parallel != 2 ||
		c.SiblingBusGuestModule == "" ||
		c.UnikraftPackage != "" ||
		c.ValidateStorageBackends {
		return fmt.Errorf("--%s requires a standalone interactive Linux diode/workload pair", pageMetadataOutputArgName)
	}
	return validatePageMetadataRoot(c.PageMetadataOutput)
}

type pageMetadataSharer interface {
	Share(context.Context, string, string, bool) error
}

func stagePageMetadata(ctx context.Context, c *launchOptions, vm pageMetadataSharer, role string) (string, error) {
	source := filepath.Join(filepath.Dir(c.SiblingBusGuestModule), pageMetadataCollector)
	if err := vm.Share(ctx, source, "/run/page-metadata-tools", true); err != nil {
		return "", fmt.Errorf("share page metadata collector: %w", err)
	}
	if root := c.PageMetadataOutput; root != "" {
		name := "diode"
		if role == workloadRole {
			name = "workload"
		} else if role != diodeRole {
			return "", fmt.Errorf("invalid page metadata role %q", role)
		}
		if err := vm.Share(ctx, filepath.Join(root, name), pageMetadataGuestResults, false); err != nil {
			return "", fmt.Errorf("share requested page metadata results: %w", err)
		}
	}
	return "cp /run/page-metadata-tools/" + pageMetadataCollector + " /run/dtb-exec/" +
		pageMetadataCollector + " && chmod 755 /run/dtb-exec/" + pageMetadataCollector + " || exit 1; ", nil
}
