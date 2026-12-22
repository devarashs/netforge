package cryptotool

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

// sealV2 builds an NFE2 file with any parameters, including ones that
// encryptData never writes.
func sealV2(t *testing.T, kdf byte, iter uint32, aad func(header []byte) []byte) []byte {
	t.Helper()
	salt, nonce := bytes.Repeat([]byte{1}, saltLen), bytes.Repeat([]byte{2}, nonceLen)
	header := append([]byte("NFE2"), kdf)
	header = binary.BigEndian.AppendUint32(header, iter)
	header = append(append(header, salt...), nonce...)
	gcm, err := newGCM(pbkdf2SHA256([]byte(testPass), salt, int(iter), keyLen))
	if err != nil {
		t.Fatal(err)
	}
	return append(header, gcm.Seal(nil, nonce, []byte("secret"), aad(header))...)
}

func wholeHeader(h []byte) []byte { return h }

// The layout is a file format: this test must not change for NFE2.
func TestNFE2Layout(t *testing.T) {
	enc := encryptFile(t, []byte("secret"))
	if want := 4 + 1 + 4 + 16 + 12 + len("secret") + 16; len(enc) != want {
		t.Errorf("length = %d, want %d", len(enc), want)
	}
	if string(enc[:4]) != "NFE2" || enc[4] != 1 {
		t.Errorf("file starts with %q, want NFE2 and key derivation id 1", enc[:5])
	}
	if n := binary.BigEndian.Uint32(enc[5:9]); n < 600_000 {
		t.Errorf("iteration count = %d, want at least 600000", n)
	}

	// A file built independently from the documented layout must decrypt.
	got, err := decryptData([]byte(testPass), sealV2(t, 1, 600_000, wholeHeader))
	if err != nil || string(got) != "secret" {
		t.Errorf("decrypt = %q, %v", got, err)
	}
}

// The count comes from the file, not from the current default.
func TestNFE2UsesStoredIterations(t *testing.T) {
	got, err := decryptData([]byte(testPass), sealV2(t, 1, 700_000, wholeHeader))
	if err != nil || string(got) != "secret" {
		t.Errorf("decrypt = %q, %v", got, err)
	}
}

func TestNFE2HeaderIsAuthenticated(t *testing.T) {
	unauthenticated := sealV2(t, 1, 600_000, func([]byte) []byte { return nil })
	if _, err := decryptData([]byte(testPass), unauthenticated); err == nil {
		t.Error("decrypt accepted a file whose header is not authenticated")
	}

	// Still in range, so only authentication can reject it.
	changed := encryptFile(t, []byte("secret"))
	binary.BigEndian.PutUint32(changed[5:9], 600_001)
	if _, err := decryptData([]byte(testPass), changed); err == nil {
		t.Error("decrypt accepted a changed iteration count")
	}

	downgraded := encryptFile(t, []byte("secret"))
	copy(downgraded, "NFE1")
	if _, err := decryptData([]byte(testPass), downgraded); err == nil {
		t.Error("decrypt accepted an NFE2 file relabelled as NFE1")
	}
}

// Bad parameters must be rejected before any key derivation. Without that,
// the largest count here would take many minutes.
func TestNFE2RejectsBadParameters(t *testing.T) {
	file := func(kdf byte, iter uint32) []byte {
		data := binary.BigEndian.AppendUint32([]byte{'N', 'F', 'E', '2', kdf}, iter)
		return append(data, make([]byte, saltLen+nonceLen+16)...)
	}
	for _, c := range []struct {
		name string
		data []byte
		want string
	}{
		{"zero iterations", file(1, 0), "iteration count"},
		{"one below the minimum", file(1, iterMin-1), "iteration count"},
		{"one above the maximum", file(1, iterMax+1), "iteration count"},
		{"largest count", file(1, 0xffffffff), "iteration count"},
		{"key derivation 0", file(0, iterDefault), "key derivation"},
		{"key derivation 2", file(2, iterDefault), "key derivation"},
		{"short NFE1 header", []byte("NFE1 short"), "truncated"},
		{"short NFE2 header", file(1, iterDefault)[:headerLenV2-1], "truncated"},
		{"future version", append([]byte("NFE3"), make([]byte, 60)...), "not netforge-encrypted data"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := decryptData([]byte(testPass), c.data)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("err = %v, want one containing %q", err, c.want)
			}
		})
	}
}
