package ahvreport

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"testing"
	"testing/iotest"
)

func signedPrefix(t *testing.T, saltLength int) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	data := make([]byte, keyOffset+keyHeader+3+modSize)
	for offset, value := range map[int]uint32{
		0: 0x46564841, 4: 4, 8: uint32(len(data) + 128), 12: 1,
		32: signedSize, 36: modSize, 40: keyOffset, 44: uint32(len(data) - keyOffset),
		keyOffset: 0x31415352, keyOffset + 4: 2048, keyOffset + 8: 3, keyOffset + 12: modSize,
	} {
		binary.LittleEndian.PutUint32(data[offset:], value)
	}
	copy(data[keyOffset+keyHeader:], []byte{1, 0, 1})
	key.N.FillBytes(data[keyOffset+keyHeader+3:])
	hash := sha256.Sum256(data[:signedSize])
	signature, err := rsa.SignPSS(rand.Reader, key, crypto.SHA256, hash[:],
		&rsa.PSSOptions{SaltLength: saltLength, Hash: crypto.SHA256})
	if err != nil {
		t.Fatal(err)
	}
	copy(data[signedSize:keyOffset], signature)
	return data
}

func TestVerifySignedPrefix(t *testing.T) {
	valid := signedPrefix(t, sha256.Size)
	if err := VerifySignedPrefix(bytes.NewReader(valid)); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		change func([]byte) []byte
	}{
		{"signed bytes", func(b []byte) []byte { b[80] ^= 1; return b }},
		{"signature", func(b []byte) []byte { b[signedSize] ^= 1; return b }},
		{"magic", func(b []byte) []byte { b[0] ^= 1; return b }},
		{"version", func(b []byte) []byte { b[4] = 3; return b }},
		{"key framing", func(b []byte) []byte { b[keyOffset+8] = 0; return b }},
		{"even exponent", func(b []byte) []byte { b[keyOffset+keyHeader+2] = 2; return b }},
		{"even modulus", func(b []byte) []byte { b[len(b)-1] &^= 1; return b }},
		{"truncated", func(b []byte) []byte { return b[:keyOffset+keyHeader-1] }},
		{"trailing bytes", func(b []byte) []byte { return append(b, 0) }},
		{"oversized", func(b []byte) []byte { return append(b, make([]byte, maxInput)...) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := VerifySignedPrefix(bytes.NewReader(test.change(bytes.Clone(valid)))); err == nil {
				t.Fatal("invalid prefix accepted")
			}
		})
	}
}

func TestVerifySignedPrefixRequiresDigestSizedSalt(t *testing.T) {
	for _, saltLength := range []int{20, rsa.PSSSaltLengthAuto} {
		if err := VerifySignedPrefix(bytes.NewReader(signedPrefix(t, saltLength))); err == nil {
			t.Fatalf("accepted salt length %d", saltLength)
		}
	}
}

func TestVerifySignedPrefixInput(t *testing.T) {
	want := errors.New("read failed")
	if err := VerifySignedPrefix(iotest.ErrReader(want)); !errors.Is(err, want) {
		t.Fatalf("error = %v, want %v", err, want)
	}
	input := bytes.NewReader(make([]byte, maxInput*2))
	if err := VerifySignedPrefix(input); err == nil {
		t.Fatal("oversized input accepted")
	}
	if read := int(input.Size()) - input.Len(); read != maxInput+1 {
		t.Fatalf("read %d bytes, want %d", read, maxInput+1)
	}
	if err := VerifySignedPrefix(io.LimitReader(input, 0)); err == nil {
		t.Fatal("empty input accepted")
	}
}
