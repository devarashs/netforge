package cryptotool

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
)

// Encrypted file formats. New files are always NFE2; NFE1 is read only.
//
//	NFE1: magic(4) || salt(16) || nonce(12) || ciphertext+tag
//	NFE2: magic(4) || kdf(1) || iterations(4, big endian) || salt(16) || nonce(12) || ciphertext+tag
//
// NFE1 always means 200,000 iterations. NFE2 stores the key-derivation
// parameters, and passes its whole header to GCM as additional data, so a
// changed header fails authentication.
const (
	magicV1 = "NFE1"
	magicV2 = "NFE2"

	headerLenV1 = len(magicV1) + saltLen + nonceLen
	headerLenV2 = len(magicV2) + 1 + 4 + saltLen + nonceLen

	kdfPBKDF2SHA256 = 1 // the only key-derivation id defined for NFE2

	iterV1 = 200_000 // fixed: changing it makes every NFE1 file unreadable
	// iterDefault is the OWASP recommendation for PBKDF2-HMAC-SHA256. It can be
	// raised (up to iterMax) without affecting existing files.
	iterDefault = 600_000

	// Accepted range for a count read from a file, which is untrusted until
	// the key is derived. No release writes fewer than iterMin, and iterMax
	// keeps a crafted file from holding the CPU for minutes.
	iterMin = 600_000
	iterMax = 10_000_000
)

// encryptData returns plaintext encrypted in the NFE2 format.
func encryptData(passphrase, plaintext []byte) ([]byte, error) {
	random := make([]byte, saltLen+nonceLen)
	if _, err := rand.Read(random); err != nil {
		return nil, err
	}

	header := make([]byte, 0, headerLenV2)
	header = append(header, magicV2...)
	header = append(header, kdfPBKDF2SHA256)
	header = binary.BigEndian.AppendUint32(header, iterDefault)
	header = append(header, random...)

	salt, nonce := random[:saltLen], random[saltLen:]
	gcm, err := newGCM(pbkdf2SHA256(passphrase, salt, iterDefault, keyLen))
	if err != nil {
		return nil, err
	}
	return append(header, gcm.Seal(nil, nonce, plaintext, header)...), nil
}

// decryptData decrypts NFE1 and NFE2 data.
func decryptData(passphrase, data []byte) ([]byte, error) {
	var (
		headerLen int
		iter      = iterV1
		aad       []byte
	)
	switch {
	case hasMagic(data, magicV1):
		headerLen = headerLenV1
	case hasMagic(data, magicV2):
		headerLen = headerLenV2
	default:
		return nil, fmt.Errorf("input is not netforge-encrypted data")
	}
	if len(data) < headerLen {
		return nil, fmt.Errorf("encrypted data is truncated")
	}
	header, ct := data[:headerLen], data[headerLen:]

	if headerLen == headerLenV2 {
		params := header[len(magicV2):]
		if params[0] != kdfPBKDF2SHA256 {
			return nil, fmt.Errorf("unsupported key derivation id %d: the data is corrupted or needs a newer netforge", params[0])
		}
		// Check the range before converting: int is 32 bits on some platforms.
		n := binary.BigEndian.Uint32(params[1:])
		if n < iterMin || n > iterMax {
			return nil, fmt.Errorf("iteration count %d is outside the accepted range %d to %d", n, iterMin, iterMax)
		}
		iter = int(n)
		aad = header
	}

	salt := header[headerLen-nonceLen-saltLen : headerLen-nonceLen]
	nonce := header[headerLen-nonceLen:]
	gcm, err := newGCM(pbkdf2SHA256(passphrase, salt, iter, keyLen))
	if err != nil {
		return nil, err
	}
	pt, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, fmt.Errorf("decryption failed: wrong passphrase or corrupted data")
	}
	return pt, nil
}

func hasMagic(data []byte, magic string) bool {
	return len(data) >= len(magic) && string(data[:len(magic)]) == magic
}
