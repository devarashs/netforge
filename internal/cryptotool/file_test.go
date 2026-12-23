package cryptotool

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const testPass = "correct horse battery staple"

func run(args ...string) error { return Command().Execute(args) }

func writeTemp(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "input")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// encryptFile runs 'crypto encrypt' on plaintext and returns the file it wrote.
func encryptFile(t *testing.T, plaintext []byte) []byte {
	t.Helper()
	out := filepath.Join(t.TempDir(), "out.enc")
	if err := run("encrypt", "-in", writeTemp(t, plaintext), "-out", out, "-pass", testPass); err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// decryptFile runs 'crypto decrypt' on data. When decryption fails it also
// checks that no output file was left behind.
func decryptFile(t *testing.T, data []byte, pass string) ([]byte, error) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "out.txt")
	if err := run("decrypt", "-in", writeTemp(t, data), "-out", out, "-pass", pass); err != nil {
		if _, statErr := os.Stat(out); !errors.Is(statErr, fs.ErrNotExist) {
			t.Errorf("failed decrypt left an output file (stat: %v)", statErr)
		}
		return nil, err
	}
	pt, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return pt, nil
}

func TestFileRoundTrip(t *testing.T) {
	cases := map[string][]byte{
		"empty":  {},
		"text":   []byte("hello\r\nworld\n"),
		"binary": bytes.Repeat([]byte{0x00, 0xff, 0x0a, 0x0d, 0x1a}, 20_000),
	}
	for name, plaintext := range cases {
		t.Run(name, func(t *testing.T) {
			enc := encryptFile(t, plaintext)
			if len(plaintext) > 0 && bytes.Contains(enc, plaintext) {
				t.Error("encrypted file contains the plaintext")
			}
			got, err := decryptFile(t, enc, testPass)
			if err != nil {
				t.Fatalf("decrypt: %v", err)
			}
			if !bytes.Equal(got, plaintext) {
				t.Errorf("round trip changed the data: got %d bytes, want %d", len(got), len(plaintext))
			}
		})
	}
}

// Salt and nonce must be fresh for every file.
func TestEncryptIsRandomized(t *testing.T) {
	a := encryptFile(t, []byte("same input"))
	b := encryptFile(t, []byte("same input"))
	if len(a) != len(b) {
		t.Fatalf("lengths differ: %d and %d", len(a), len(b))
	}
	saltStart := len(a) - len("same input") - 16 - nonceLen - saltLen // 16 = GCM tag
	nonceStart := saltStart + saltLen
	if bytes.Equal(a[saltStart:nonceStart], b[saltStart:nonceStart]) {
		t.Error("salt was reused")
	}
	if bytes.Equal(a[nonceStart:nonceStart+nonceLen], b[nonceStart:nonceStart+nonceLen]) {
		t.Error("nonce was reused")
	}
}

func TestDecryptWrongPassphrase(t *testing.T) {
	enc := encryptFile(t, []byte("secret"))
	_, err := decryptFile(t, enc, "not the passphrase")
	if err == nil || !strings.Contains(err.Error(), "wrong passphrase or corrupted data") {
		t.Errorf("err = %v, want a decryption failure", err)
	}
}

func TestDecryptTruncated(t *testing.T) {
	enc := encryptFile(t, []byte("secret"))
	body := len("secret") + 16 // ciphertext + GCM tag
	for name, n := range map[string]int{
		"empty file":     0,
		"part of magic":  3,
		"magic only":     4,
		"part of header": len(enc) - body - 1,
		"header only":    len(enc) - body,
		"part of tag":    len(enc) - body + 10,
		"last byte":      len(enc) - 1,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := decryptFile(t, enc[:n], testPass); err == nil {
				t.Errorf("decrypt accepted a file cut to %d of %d bytes", n, len(enc))
			}
		})
	}
}

func TestDecryptTampered(t *testing.T) {
	enc := encryptFile(t, []byte("secret"))
	ct := len(enc) - 16 - len("secret")
	for name, i := range map[string]int{
		"magic":      0,
		"salt":       ct - nonceLen - saltLen,
		"nonce":      ct - nonceLen,
		"ciphertext": ct,
		"tag":        len(enc) - 1,
	} {
		t.Run(name, func(t *testing.T) {
			bad := bytes.Clone(enc)
			bad[i] ^= 0x01
			if _, err := decryptFile(t, bad, testPass); err == nil {
				t.Errorf("decrypt accepted a file with byte %d changed", i)
			}
		})
	}
	t.Run("appended byte", func(t *testing.T) {
		if _, err := decryptFile(t, append(bytes.Clone(enc), 0), testPass); err == nil {
			t.Error("decrypt accepted a file with a byte appended")
		}
	})
}

func TestDecryptForeignFile(t *testing.T) {
	_, err := decryptFile(t, bytes.Repeat([]byte("plain text "), 20), testPass)
	if err == nil || !strings.Contains(err.Error(), "not netforge-encrypted data") {
		t.Errorf("err = %v, want a format error", err)
	}
}

func TestPassphraseSource(t *testing.T) {
	in := writeTemp(t, []byte("secret"))
	out := filepath.Join(t.TempDir(), "out.enc")

	t.Setenv("NETFORGE_PASS", "")
	if err := run("encrypt", "-in", in, "-out", out); err == nil || !strings.Contains(err.Error(), "no passphrase") {
		t.Errorf("err = %v, want a missing passphrase error", err)
	}

	t.Setenv("NETFORGE_PASS", testPass)
	if err := run("encrypt", "-in", in, "-out", out); err != nil {
		t.Fatalf("encrypt with NETFORGE_PASS: %v", err)
	}
	enc, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := decryptFile(t, enc, testPass); err != nil || string(got) != "secret" {
		t.Errorf("decrypt = %q, %v", got, err)
	}
}

// testdata/nfe1.enc was written by the v0.1.2 code, before NFE2 existed.
// Files like it must stay readable.
func TestDecryptNFE1Fixture(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "nfe1.enc"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(data, []byte("NFE1")) {
		t.Fatalf("fixture starts with %q", data[:4])
	}
	got, err := decryptFile(t, data, testPass)
	if err != nil {
		t.Fatal(err)
	}
	if want := "Encrypted by netforge v0.1.2 in the NFE1 format.\n"; string(got) != want {
		t.Errorf("decrypted %q, want %q", got, want)
	}
	if _, err := decryptFile(t, data, "not the passphrase"); err == nil {
		t.Error("decrypt accepted a wrong passphrase")
	}
}

func TestOutputFileMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no Unix permission bits")
	}
	dir := t.TempDir()
	enc, dec := filepath.Join(dir, "out.enc"), filepath.Join(dir, "out.txt")
	if err := run("encrypt", "-in", writeTemp(t, []byte("secret")), "-out", enc, "-pass", testPass); err != nil {
		t.Fatal(err)
	}
	if err := run("decrypt", "-in", enc, "-out", dec, "-pass", testPass); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{enc, dec} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Errorf("%s mode = %o, want 600", filepath.Base(path), perm)
		}
	}
}

func TestFailedDecryptKeepsExistingOutput(t *testing.T) {
	in := writeTemp(t, encryptFile(t, []byte("secret")))
	out := writeTemp(t, []byte("already here"))
	if err := run("decrypt", "-in", in, "-out", out, "-pass", "not the passphrase"); err == nil {
		t.Fatal("decrypt accepted a wrong passphrase")
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "already here" {
		t.Errorf("failed decrypt changed the existing output file to %q", got)
	}
}

func TestRSAKeygenWritesBothOrNeither(t *testing.T) {
	base := filepath.Join(t.TempDir(), "id")
	if err := os.WriteFile(base+".pem", []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(base+".pub.pem", 0o700); err != nil { // a folder cannot be overwritten
		t.Fatal(err)
	}
	if err := run("rsa-keygen", "-bits", "2048", "-out", base); err == nil {
		t.Error("expected an error")
	}
	if got, err := os.ReadFile(base + ".pem"); err != nil || string(got) != "keep me" {
		t.Errorf("the private key changed to %q (%v)", got, err)
	}

	if err := os.Remove(base + ".pub.pem"); err != nil {
		t.Fatal(err)
	}
	if err := run("rsa-keygen", "-bits", "2048", "-out", base); err != nil {
		t.Fatal(err)
	}
	pub, err := loadRSAPublic(base + ".pub.pem")
	if err != nil {
		t.Fatal(err)
	}
	priv, err := loadRSAPrivate(base + ".pem")
	if err != nil {
		t.Fatal(err)
	}
	if !priv.PublicKey.Equal(pub) {
		t.Error("the keys do not match")
	}
}
