//go:build windows

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urfave/cli"
)

func TestGuestCommandPlan(t *testing.T) {
	root := t.TempDir()
	for name, data := range map[string]string{
		"guest.vmgs": "VMGS fixture",
		"manifest.json": `{"guest_arch":"x64","guest_configs":[{
			"isolation_type":{"snp":{}},
			"image":{"snp_linux_direct":{"processor_count":4,"memory_page_count":32768}}
		}]}`,
		"config.json": `{"version":1,"kind":"guest",
			"image":{"type":"snp-direct","vmgs":"guest.vmgs","manifest":"manifest.json"},
			"runtime":{"stateDirectory":"results"}}`,
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var output bytes.Buffer
	app := cli.NewApp()
	app.Writer = &output
	app.Commands = []cli.Command{guestCommand}
	app.Flags = []cli.Flag{cli.Uint64Flag{Name: "cpus"}}
	if err := app.Run([]string{"runner", "guest", "plan", "--config", filepath.Join(root, "config.json")}); err != nil {
		t.Fatal(err)
	}
	var plan struct {
		ProcessorCount int `json:"processor_count"`
		MemoryMB       int `json:"memory_mb"`
	}
	if err := json.Unmarshal(output.Bytes(), &plan); err != nil {
		t.Fatal(err)
	}
	if plan.ProcessorCount != 4 || plan.MemoryMB != 130 {
		t.Fatalf("incorrect command plan: %+v", plan)
	}
	for _, args := range [][]string{
		{"guest", "plan"},
		{"guest", "plan", "--config", filepath.Join(root, "config.json"), "unexpected"},
		{"--cpus", "8", "guest", "plan", "--config", filepath.Join(root, "config.json")},
		{"guest", "stop", "--config", filepath.Join(root, "config.json")},
		{"guest", "status"},
	} {
		if err := app.Run(append([]string{"runner"}, args...)); err == nil {
			t.Fatalf("invalid guest CLI accepted: %s", strings.Join(args, " "))
		}
	}
	if _, err := os.Stat(filepath.Join(root, "results")); !os.IsNotExist(err) {
		t.Fatal("plan created a runtime directory")
	}
}
