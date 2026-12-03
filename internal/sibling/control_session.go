//go:build windows

package sibling

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/Microsoft/go-winio/pkg/guid"
	"golang.org/x/sys/windows"
)

const (
	ControlSessionFilename = "sibling-session.json"
	ControlOwnerHCS        = "hcs"
	ControlOwnerContainerd = "containerd"
)

// ControlSessionState identifies control endpoints, not guest readiness or
// authority to terminate a VM. Containerd lifecycle remains with its CRI owner.
type ControlSessionState struct {
	Version   int               `json:"version"`
	ID        string            `json:"id"`
	Owner     string            `json:"owner"`
	VMs       map[string]string `json:"vms"`
	Endpoints map[string]string `json:"endpoints"`
}

func controlPipe(id, name string) string { return `\\.\pipe\hcsshim-sibling-` + id + "-" + name }

func (s *ControlSessionState) validate() error {
	id, err := guid.FromString(s.ID)
	if err != nil || id.String() != s.ID || s.Version != 1 ||
		(s.Owner != ControlOwnerHCS && s.Owner != ControlOwnerContainerd) ||
		len(s.VMs) == 0 || len(s.VMs) > 2 {
		return errors.New("invalid sibling control session identity or owner")
	}
	expected := len(s.VMs)
	if s.Owner == ControlOwnerHCS {
		expected++
	}
	if len(s.Endpoints) != expected {
		return errors.New("invalid sibling control session endpoints")
	}
	seen := make(map[string]bool)
	for role, vm := range s.VMs {
		if !validSealRole(role) || strings.TrimSpace(vm) == "" ||
			strings.ContainsRune(vm, '\x00') || seen[strings.ToLower(vm)] ||
			s.Endpoints[role] != controlPipe(s.ID, role) {
			return errors.New("invalid sibling control session VM or role endpoint")
		}
		seen[strings.ToLower(vm)] = true
	}
	if s.Owner == ControlOwnerHCS && s.Endpoints["stop"] != controlPipe(s.ID, "stop") {
		return errors.New("invalid sibling control session stop endpoint")
	}
	return nil
}

func (s *ControlSessionState) Pipe(name string) (string, error) {
	if s == nil {
		return "", errors.New("a saved sibling control session is required")
	}
	if err := s.validate(); err != nil {
		return "", err
	}
	path, ok := s.Endpoints[name]
	if !ok {
		return "", fmt.Errorf("session has no %s endpoint; containerd-owned sessions must be stopped through CRI", name)
	}
	return path, nil
}

// ControlSession holds the exclusive publication lease for one saved path.
// Closing it leaves the exact old identity on disk; stale clients never discover
// a replacement launch through an old endpoint.
type ControlSession struct {
	state     *ControlSessionState
	path      string
	lease     *os.File
	closeOnce sync.Once
	closeErr  error
}

func (s *ControlSession) Path() string { return s.path }
func (s *ControlSession) Pipe(name string) (string, error) {
	if s == nil {
		return "", errors.New("a sibling control session owner is required")
	}
	return s.state.Pipe(name)
}
func (s *ControlSession) Close() error {
	s.closeOnce.Do(func() { s.closeErr = s.lease.Close() })
	return s.closeErr
}

func controlStateLock(path string, exclusive bool) (*os.File, error) {
	file, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	var flags uint32
	if exclusive {
		flags = windows.LOCKFILE_EXCLUSIVE_LOCK
	}
	if err := windows.LockFileEx(windows.Handle(file.Fd()), flags, 0, 1, 0, &windows.Overlapped{}); err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}

func validateControlSessionPath(path string) error {
	if !filepath.IsAbs(path) || strings.ContainsRune(path, '\x00') {
		return errors.New("sibling control session requires an absolute file path")
	}
	return nil
}

// NewControlSession publishes a fresh endpoint namespace under an exclusive
// owner lease. Callers retain the lease through their existing VM cleanup.
func NewControlSession(path, owner string, vms map[string]string) (_ *ControlSession, resultErr error) {
	if err := validateControlSessionPath(path); err != nil {
		return nil, err
	}
	id, err := guid.NewV4()
	if err != nil {
		return nil, err
	}
	state := &ControlSessionState{
		Version: 1, ID: id.String(), Owner: owner,
		VMs: make(map[string]string), Endpoints: make(map[string]string),
	}
	for role, vm := range vms {
		state.VMs[role] = vm
		state.Endpoints[role] = controlPipe(state.ID, role)
	}
	if owner == ControlOwnerHCS {
		state.Endpoints["stop"] = controlPipe(state.ID, "stop")
	}
	if err := state.validate(); err != nil {
		return nil, err
	}
	name, err := windows.UTF16PtrFromString(path + ".owner")
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0,
		nil, windows.OPEN_ALWAYS, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, fmt.Errorf("sibling control session already owned or unavailable: %w", err)
	}
	session := &ControlSession{state: state, path: path, lease: os.NewFile(uintptr(handle), path+".owner")}
	defer func() {
		if resultErr != nil {
			resultErr = errors.Join(resultErr, session.Close())
		}
	}()
	lock, err := controlStateLock(path, true)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return nil, err
	}
	temp := path + "." + state.ID + ".tmp"
	defer func() {
		if err := os.Remove(temp); err != nil && !errors.Is(err, os.ErrNotExist) {
			resultErr = errors.Join(resultErr, err)
		}
	}()
	if err := os.WriteFile(temp, data, 0600); err != nil {
		return nil, err
	}
	if err := os.Rename(temp, path); err != nil {
		return nil, err
	}
	return session, nil
}

func LoadControlSession(path string) (*ControlSessionState, error) {
	if err := validateControlSessionPath(path); err != nil {
		return nil, err
	}
	lock, err := controlStateLock(path, false)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 16385))
	if err != nil {
		return nil, err
	}
	if len(data) > 16384 {
		return nil, errors.New("sibling control session exceeds 16 KiB")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var state ControlSessionState
	if err := decoder.Decode(&state); err != nil {
		return nil, err
	}
	var extra interface{}
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("sibling control session contains trailing data")
	}
	if err := state.validate(); err != nil {
		return nil, err
	}
	return &state, nil
}
