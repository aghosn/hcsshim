//go:build windows

package guestboot

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func writeGuestFixture(t *testing.T, cpus int) (string, map[string]any) {
	t.Helper()
	root := t.TempDir()
	for name, content := range map[string]string{
		"guest.vmgs": "VMGS fixture",
		"launch-manifest.json": `{"guest_arch":"x64","guest_configs":[{
			"isolation_type":{"snp":{}},
			"image":{"snp_linux_direct":{"processor_count":` + strconv.Itoa(cpus) + `,"memory_page_count":32768}}
		}]}`,
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	config := map[string]any{
		"version": 1, "kind": "guest",
		"image":   map[string]any{"type": "snp-direct", "vmgs": "guest.vmgs", "manifest": "launch-manifest.json"},
		"runtime": map[string]any{"stateDirectory": "results"},
	}
	return filepath.Join(root, "guest.json"), config
}

func saveGuestFixture(t *testing.T, path string, config map[string]any) {
	t.Helper()
	data, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestGuestPlanInferredResourcesWithoutTestSettings(t *testing.T) {
	for _, cpus := range []int{2, 4, 8, 256} {
		t.Run(strconv.Itoa(cpus), func(t *testing.T) {
			path, config := writeGuestFixture(t, cpus)
			saveGuestFixture(t, path, config)
			plan, err := LoadPlan(path, "")
			if err != nil {
				t.Fatal(err)
			}
			if plan.ProcessorCount != cpus || plan.MemoryMB != 130 ||
				plan.StateDirectory != filepath.Join(filepath.Dir(path), "results") ||
				plan.VMGS != filepath.Join(filepath.Dir(path), "guest.vmgs") {
				t.Fatalf("incorrect resolved plan: %+v", plan)
			}
			if _, err := os.Stat(plan.StateDirectory); !os.IsNotExist(err) {
				t.Fatal("planning created output")
			}
			data, err := json.Marshal(plan)
			if err != nil || strings.Contains(string(data), "readiness") ||
				strings.Contains(string(data), "markers") || strings.Contains(string(data), "timeout") {
				t.Fatalf("normal launch plan contains test settings: %s (%v)", data, err)
			}
			override := filepath.Join(t.TempDir(), "output")
			plan, err = LoadPlan(path, override)
			if err != nil || plan.StateDirectory != override {
				t.Fatalf("output override lost: %+v %v", plan, err)
			}
		})
	}
}

func TestGuestPlanExplicitResources(t *testing.T) {
	path, config := writeGuestFixture(t, 1)
	config["resources"] = map[string]any{"processor_count": 1, "memory_mb": 130}
	saveGuestFixture(t, path, config)
	plan, err := LoadPlan(path, "")
	if err != nil {
		t.Fatal(err)
	}
	if plan.ProcessorCount != 1 || plan.MemoryMB != 130 {
		t.Fatalf("explicit resources lost: %+v", plan)
	}
}

func TestGuestPlanRejectsInvalidConfiguration(t *testing.T) {
	for name, edit := range map[string]func(map[string]any){
		"version":       func(c map[string]any) { c["version"] = 2 },
		"unknown":       func(c map[string]any) { c["typo"] = true },
		"kind":          func(c map[string]any) { c["kind"] = "linux" },
		"image type":    func(c map[string]any) { c["image"].(map[string]any)["type"] = "efi" },
		"missing VMGS":  func(c map[string]any) { c["image"].(map[string]any)["vmgs"] = "missing.vmgs" },
		"missing image": func(c map[string]any) { c["image"] = nil },
		"digest":        func(c map[string]any) { c["image"].(map[string]any)["sha256"] = "bad" },
		"CPUs":          func(c map[string]any) { c["resources"] = map[string]any{"processor_count": 8} },
		"memory":        func(c map[string]any) { c["resources"] = map[string]any{"memory_mb": 128} },
		"zero CPUs":     func(c map[string]any) { c["resources"] = map[string]any{"processor_count": 0} },
		"wrong type":    func(c map[string]any) { c["resources"] = map[string]any{"processor_count": "4"} },
		"lifetime":      func(c map[string]any) { c["lifetime"] = map[string]any{"action": "terminate-after-ready"} },
		"readiness":     func(c map[string]any) { c["readiness"] = map[string]any{"markers": []string{"Ready"}} },
		"output":        func(c map[string]any) { c["runtime"].(map[string]any)["stateDirectory"] = "" },
	} {
		t.Run(name, func(t *testing.T) {
			path, config := writeGuestFixture(t, 4)
			edit(config)
			saveGuestFixture(t, path, config)
			if _, err := LoadPlan(path, ""); err == nil {
				t.Fatal("invalid configuration accepted")
			}
		})
	}
	for _, text := range []string{
		"null", "{}", `{"version":1} {}`, `{"version":1,"kind":"guest","readiness":{"typo":1}}`,
		strings.Repeat(" ", 65537) + "{}",
	} {
		path, _ := writeGuestFixture(t, 4)
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadPlan(path, ""); err == nil {
			t.Fatal("malformed/unbounded document accepted")
		}
	}
}
