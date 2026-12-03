// Package ahvreport verifies the signed AHVF v4 prefix using its
// embedded CPA RSA public key. It does not authenticate that key.
package ahvreport

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
)

const (
	signedSize = 192
	keyOffset  = 448
	keyHeader  = 24
	modSize    = 256
	maxInput   = keyOffset + keyHeader + modSize + 4
)

// verify accepts exactly the AHVF signed bytes, signature and RSA1 public blob
// (no attachments). It uses the wire-format SHA-256 PSS salt length of 32 bytes.
func verify(data []byte) error {
	if len(data) < keyOffset+keyHeader || len(data) > maxInput {
		return errors.New("invalid signed prefix size")
	}
	word := func(offset int) uint32 { return binary.LittleEndian.Uint32(data[offset:]) }
	if word(0) != 0x46564841 || word(4) != 4 || word(8) < uint32(len(data)) ||
		word(12) != 1 || word(32) != signedSize || word(36) != modSize ||
		word(40) != keyOffset || word(44) != uint32(len(data)-keyOffset) {
		return errors.New("invalid AHVF signed prefix")
	}
	expSize := word(keyOffset + 8)
	if word(keyOffset) != 0x31415352 || word(keyOffset+4) != 2048 ||
		expSize < 1 || expSize > 4 || word(keyOffset+12) != modSize ||
		word(keyOffset+16) != 0 || word(keyOffset+20) != 0 ||
		len(data) != keyOffset+keyHeader+int(expSize)+modSize {
		return errors.New("invalid CPA RSA public blob")
	}
	expStart := keyOffset + keyHeader
	modStart := expStart + int(expSize)
	exponent := new(big.Int).SetBytes(data[expStart:modStart]).Uint64()
	modulus := new(big.Int).SetBytes(data[modStart:])
	if exponent < 3 || exponent > 0x7fffffff || exponent%2 == 0 ||
		modulus.BitLen() != 2048 || modulus.Bit(0) != 1 {
		return errors.New("invalid CPA RSA public parameters")
	}
	key := rsa.PublicKey{N: modulus, E: int(exponent)}
	hash := sha256.Sum256(data[:signedSize])
	return rsa.VerifyPSS(&key, crypto.SHA256, hash[:], data[signedSize:keyOffset],
		&rsa.PSSOptions{SaltLength: sha256.Size, Hash: crypto.SHA256})
}

// VerifySignedPrefix reads one bounded AHVF prefix without attachments and
// verifies its signature. The embedded CPA key is not authenticated.
func VerifySignedPrefix(input io.Reader) error {
	data, err := io.ReadAll(io.LimitReader(input, maxInput+1))
	if err != nil {
		return err
	}
	return verify(data)
}
