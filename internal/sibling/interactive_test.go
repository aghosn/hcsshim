//go:build windows

package sibling

import (
	"bytes"
	"testing"
)

func TestPairShellFrameMatchesExistingAttachClient(t *testing.T) {
	kind, payload, err := ReadTerminalFrame(bytes.NewReader([]byte{1, 4, 0, 120, 0, 40, 0}))
	if err != nil || kind != 1 || !bytes.Equal(payload, []byte{120, 0, 40, 0}) {
		t.Fatalf("existing resize frame rejected: %d %v %v", kind, payload, err)
	}
	for _, frame := range [][]byte{{1}, {1, 4, 0, 120, 0}} {
		if _, _, err := ReadTerminalFrame(bytes.NewReader(frame)); err == nil {
			t.Fatal("accepted truncated attach frame")
		}
	}
}
