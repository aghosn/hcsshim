//go:build windows

package guestboot

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

type guestConfig struct {
	Version int    `json:"version"`
	Kind    string `json:"kind"`
	Image   struct {
		Type     string `json:"type"`
		VMGS     string `json:"vmgs"`
		Manifest string `json:"manifest"`
		SHA256   string `json:"sha256,omitempty"`
	} `json:"image"`
	Resources struct {
		Processors *int `json:"processor_count,omitempty"`
		MemoryMB   *int `json:"memory_mb,omitempty"`
	} `json:"resources,omitempty"`
	Runtime struct {
		StateDirectory string `json:"stateDirectory"`
	} `json:"runtime"`
}

// Plan is a validated, resolved bare-guest launch. Planning never creates a VM.
type Plan struct {
	Version        int    `json:"version"`
	Kind           string `json:"kind"`
	ImageType      string `json:"image_type"`
	VMGS           string `json:"vmgs"`
	Manifest       string `json:"manifest"`
	ExpectedSHA256 string `json:"expected_sha256,omitempty"`
	ProcessorCount int    `json:"processor_count"`
	MemoryMB       int    `json:"memory_mb"`
	StateDirectory string `json:"state_directory"`
}

func decodeConfig(reader io.Reader) (*guestConfig, error) {
	limited := &io.LimitedReader{R: reader, N: (64 << 10) + 1}
	decoder := json.NewDecoder(limited)
	decoder.DisallowUnknownFields()
	var config guestConfig
	if err := decoder.Decode(&config); err != nil {
		return nil, fmt.Errorf("decode guest configuration: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) || limited.N == 0 {
		return nil, errors.New("guest configuration must contain one JSON document of at most 64 KiB")
	}
	return &config, nil
}

func regularInput(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		return fmt.Errorf("expected a regular, nonempty guest input: %s", path)
	}
	return nil
}

// LoadPlan resolves image/resources from JSON relative to its file.
// Explicit resource values must match the image manifest; omitted ones are inferred.
func LoadPlan(path, outputOverride string) (*Plan, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	config, err := decodeConfig(file)
	if err != nil {
		return nil, err
	}
	if config.Version != 1 || config.Kind != "guest" || config.Image.Type != "snp-direct" {
		return nil, errors.New("guest configuration requires version=1, kind=guest and image.type=snp-direct")
	}
	if config.Image.VMGS == "" || config.Image.Manifest == "" || config.Runtime.StateDirectory == "" {
		return nil, errors.New("guest image.vmgs, image.manifest and runtime.stateDirectory are required")
	}
	if config.Image.SHA256 != "" {
		raw, err := hex.DecodeString(config.Image.SHA256)
		if err != nil || len(raw) != 32 {
			return nil, errors.New("image.sha256 must contain 64 hex digits when supplied")
		}
	}
	resolve := func(value string) string {
		if filepath.IsAbs(value) {
			return filepath.Clean(value)
		}
		return filepath.Join(filepath.Dir(path), value)
	}
	plan := &Plan{
		Version: 1, Kind: config.Kind, ImageType: config.Image.Type,
		VMGS: resolve(config.Image.VMGS), Manifest: resolve(config.Image.Manifest),
		ExpectedSHA256: config.Image.SHA256, StateDirectory: resolve(config.Runtime.StateDirectory),
	}
	for _, input := range []string{plan.VMGS, plan.Manifest} {
		if err := regularInput(input); err != nil {
			return nil, err
		}
	}
	plan.ProcessorCount, plan.MemoryMB, err = manifestResources(plan.Manifest)
	if err != nil {
		return nil, err
	}
	if (config.Resources.Processors != nil && *config.Resources.Processors != plan.ProcessorCount) ||
		(config.Resources.MemoryMB != nil && *config.Resources.MemoryMB != plan.MemoryMB) {
		return nil, errors.New("guest resources conflict with the image launch manifest; rebuild the image before changing its VP count or memory")
	}
	if outputOverride != "" {
		plan.StateDirectory, err = filepath.Abs(outputOverride)
		if err != nil {
			return nil, err
		}
	}
	plan.StateDirectory, err = localOutput(plan.StateDirectory)
	if err != nil {
		return nil, err
	}
	return plan, nil
}
