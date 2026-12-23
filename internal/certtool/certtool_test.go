package certtool

import (
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func run(args ...string) error { return Command().Execute(args) }

func mustRun(t *testing.T, args ...string) {
	t.Helper()
	if err := run(args...); err != nil {
		t.Fatalf("cert %s: %v", strings.Join(args, " "), err)
	}
}

func readPEM(t *testing.T, path, wantType string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != wantType || len(rest) != 0 {
		t.Fatalf("%s is not a single %s PEM block", path, wantType)
	}
	return block.Bytes
}

// loadPair reads <base>.pem and <base>.key and checks that they belong together.
func loadPair(t *testing.T, base string) *x509.Certificate {
	t.Helper()
	cert, err := x509.ParseCertificate(readPEM(t, base+".pem", "CERTIFICATE"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.ParsePKCS8PrivateKey(readPEM(t, base+".key", "PRIVATE KEY"))
	if err != nil {
		t.Fatal(err)
	}
	pub, ok := key.(crypto.Signer).Public().(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !pub.Equal(cert.PublicKey) {
		t.Errorf("%s.key does not match the certificate", base)
	}
	return cert
}

func pool(certs ...*x509.Certificate) *x509.CertPool {
	p := x509.NewCertPool()
	for _, c := range certs {
		p.AddCert(c)
	}
	return p
}

// checkValidity checks that cert is valid now and expires in about days days.
func checkValidity(t *testing.T, cert *x509.Certificate, days int) {
	t.Helper()
	now := time.Now()
	if cert.NotBefore.After(now) {
		t.Errorf("NotBefore %s is in the future", cert.NotBefore)
	}
	if diff := cert.NotAfter.Sub(now.AddDate(0, 0, days)).Abs(); diff > 5*time.Minute {
		t.Errorf("NotAfter = %s, want about %d days from now", cert.NotAfter, days)
	}
}

func TestCA(t *testing.T) {
	base := filepath.Join(t.TempDir(), "ca")
	mustRun(t, "ca", "-cn", "Test CA", "-org", "Test Org", "-days", "30", "-out", base)
	ca := loadPair(t, base)

	if ca.Subject.CommonName != "Test CA" || !slices.Equal(ca.Subject.Organization, []string{"Test Org"}) {
		t.Errorf("subject = %s", ca.Subject)
	}
	if !ca.IsCA || !ca.BasicConstraintsValid {
		t.Error("certificate is not marked as a CA")
	}
	if ca.MaxPathLen != 0 || !ca.MaxPathLenZero {
		t.Errorf("path length = %d (zero set: %t), want an explicit 0", ca.MaxPathLen, ca.MaxPathLenZero)
	}
	if want := x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature; ca.KeyUsage != want {
		t.Errorf("key usage = %b, want %b", ca.KeyUsage, want)
	}
	if err := ca.CheckSignatureFrom(ca); err != nil {
		t.Errorf("not self-signed: %v", err)
	}
	checkValidity(t, ca, 30)

	if runtime.GOOS != "windows" { // Windows has no Unix permission bits
		info, err := os.Stat(base + ".key")
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Errorf("private key mode = %o, want 600", perm)
		}
	}
}

func TestServerSignedByCA(t *testing.T) {
	dir := t.TempDir()
	caBase, otherBase, leafBase := filepath.Join(dir, "ca"), filepath.Join(dir, "other"), filepath.Join(dir, "leaf")
	mustRun(t, "ca", "-cn", "Test CA", "-out", caBase)
	mustRun(t, "ca", "-cn", "Test CA", "-out", otherBase)
	mustRun(t, "server", "-cn", "api", "-dns", "api.test, www.api.test", "-ip", "192.0.2.1,2001:db8::1",
		"-days", "90", "-ca-cert", caBase+".pem", "-ca-key", caBase+".key", "-out", leafBase)
	ca, other, leaf := loadPair(t, caBase), loadPair(t, otherBase), loadPair(t, leafBase)

	for _, host := range []string{"api.test", "www.api.test", "192.0.2.1", "2001:db8::1"} {
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool(ca), DNSName: host}); err != nil {
			t.Errorf("verify for %s: %v", host, err)
		}
	}
	for _, host := range []string{"other.test", "192.0.2.2", "api"} {
		if err := leaf.VerifyHostname(host); err == nil {
			t.Errorf("certificate is valid for %s, which was not requested", host)
		}
	}
	// Same name, different key: the chain must not verify.
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool(other)}); err == nil {
		t.Error("certificate verifies against a CA that did not sign it")
	}

	if leaf.Issuer.String() != ca.Subject.String() {
		t.Errorf("issuer = %s, want %s", leaf.Issuer, ca.Subject)
	}
	if leaf.SerialNumber.Cmp(ca.SerialNumber) == 0 {
		t.Error("leaf and CA share a serial number")
	}
	if leaf.IsCA || leaf.KeyUsage&x509.KeyUsageCertSign != 0 {
		t.Error("server certificate can sign other certificates")
	}
	if want := x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment; leaf.KeyUsage != want {
		t.Errorf("key usage = %b, want %b", leaf.KeyUsage, want)
	}
	if want := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}; !slices.Equal(leaf.ExtKeyUsage, want) {
		t.Errorf("extended key usage = %v, want %v", leaf.ExtKeyUsage, want)
	}
	checkValidity(t, leaf, 90)
}

func TestServerSelfSigned(t *testing.T) {
	base := filepath.Join(t.TempDir(), "server")
	mustRun(t, "server", "-out", base)
	cert := loadPair(t, base)
	for _, host := range []string{"localhost", "127.0.0.1", "::1"} {
		if _, err := cert.Verify(x509.VerifyOptions{Roots: pool(cert), DNSName: host}); err != nil {
			t.Errorf("verify for %s: %v", host, err)
		}
	}
	if cert.Issuer.String() != cert.Subject.String() {
		t.Errorf("issuer %s differs from subject %s", cert.Issuer, cert.Subject)
	}
	checkValidity(t, cert, 825)
}

func TestKeyTypes(t *testing.T) {
	// rsa4096 uses the same code path as rsa and is slow to generate.
	for kind, want := range map[string]x509.PublicKeyAlgorithm{
		"rsa":     x509.RSA,
		"ecdsa":   x509.ECDSA,
		"p384":    x509.ECDSA,
		"ed25519": x509.Ed25519,
	} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			ca, leaf := filepath.Join(dir, "ca"), filepath.Join(dir, "leaf")
			mustRun(t, "ca", "-key-type", kind, "-out", ca)
			mustRun(t, "server", "-key-type", kind, "-ca-cert", ca+".pem", "-ca-key", ca+".key", "-out", leaf)
			cert := loadPair(t, leaf)
			if cert.PublicKeyAlgorithm != want {
				t.Errorf("algorithm = %s, want %s", cert.PublicKeyAlgorithm, want)
			}
			if _, err := cert.Verify(x509.VerifyOptions{Roots: pool(loadPair(t, ca)), DNSName: "localhost"}); err != nil {
				t.Errorf("verify: %v", err)
			}
		})
	}
}

func TestServerErrors(t *testing.T) {
	dir := t.TempDir()
	ca, out := filepath.Join(dir, "ca"), filepath.Join(dir, "out")
	mustRun(t, "ca", "-out", ca)
	for name, args := range map[string][]string{
		"unknown key type":    {"-key-type", "dsa"},
		"CA cert without key": {"-ca-cert", ca + ".pem"},
		"CA key without cert": {"-ca-key", ca + ".key"},
		"missing CA file":     {"-ca-cert", ca + ".missing", "-ca-key", ca + ".key"},
		"key used as cert":    {"-ca-cert", ca + ".key", "-ca-key", ca + ".key"},
	} {
		t.Run(name, func(t *testing.T) {
			if err := run(append([]string{"server", "-out", out}, args...)...); err == nil {
				t.Error("expected an error")
			}
			if _, err := os.Stat(out + ".pem"); err == nil {
				t.Error("a certificate was written despite the error")
			}
		})
	}
}

func TestInspect(t *testing.T) {
	base := filepath.Join(t.TempDir(), "server")
	mustRun(t, "server", "-cn", "inspect me", "-dns", "a.test,b.test", "-ip", "192.0.2.1", "-out", base)

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	old := os.Stdout
	os.Stdout = w
	runErr := run("inspect", "-file", base+".pem")
	os.Stdout = old
	w.Close()
	if runErr != nil {
		t.Fatal(runErr)
	}
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"CN=inspect me", "a.test, b.test", "192.0.2.1", "Is CA:        false", "ECDSA"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("output does not contain %q:\n%s", want, out)
		}
	}

	if err := run("inspect"); err == nil {
		t.Error("inspect without -file succeeded")
	}
}

func TestServerRejectsInvalidIP(t *testing.T) {
	for _, bad := range []string{"10.0.0.300", "localhost", "10.0.0.0/8"} {
		dir := t.TempDir()
		err := run("server", "-ip", "127.0.0.1, "+bad, "-out", filepath.Join(dir, "server"))
		if err == nil || !strings.Contains(err.Error(), bad) {
			t.Errorf("-ip %s: err = %v, want one that names the bad value", bad, err)
		}
		if files, _ := os.ReadDir(dir); len(files) != 0 {
			t.Errorf("-ip %s: files were written despite the error", bad)
		}
	}
}

func TestServerWithoutIPs(t *testing.T) {
	base := filepath.Join(t.TempDir(), "server")
	mustRun(t, "server", "-ip", "", "-out", base)
	if ips := loadPair(t, base).IPAddresses; len(ips) != 0 {
		t.Errorf("IP addresses = %v, want none", ips)
	}
}

// If the key cannot be written, the certificate must not change either: the two
// would no longer match.
func TestFailedKeyKeepsCertificate(t *testing.T) {
	for _, cmd := range []string{"ca", "server"} {
		t.Run(cmd, func(t *testing.T) {
			dir := t.TempDir()
			base := filepath.Join(dir, "out")
			if err := os.WriteFile(base+".pem", []byte("keep me"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(base+".key", 0o700); err != nil { // a folder cannot be overwritten
				t.Fatal(err)
			}
			if err := run(cmd, "-out", base); err == nil {
				t.Error("expected an error")
			}
			if got, err := os.ReadFile(base + ".pem"); err != nil || string(got) != "keep me" {
				t.Errorf("the certificate changed to %q (%v)", got, err)
			}
			if files, _ := os.ReadDir(dir); len(files) != 2 {
				t.Errorf("files left behind: %v", files)
			}
		})
	}
}
