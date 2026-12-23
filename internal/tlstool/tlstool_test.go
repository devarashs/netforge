package tlstool

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/devarashs/netforge/internal/certtool"
)

const testTimeout = 10 * time.Second

func makeCert(t *testing.T, args ...string) {
	t.Helper()
	if err := certtool.Command().Execute(args); err != nil {
		t.Fatalf("cert %s: %v", strings.Join(args, " "), err)
	}
}

// makeCA creates a CA and returns its base path.
func makeCA(t *testing.T) string {
	t.Helper()
	base := filepath.Join(t.TempDir(), "ca")
	makeCert(t, "ca", "-cn", "Test CA", "-out", base)
	return base
}

// serve starts a TLS server on 127.0.0.1 with a certificate signed by ca, or
// self-signed if ca is empty, and returns its address and certificate file.
func serve(t *testing.T, ca string, certArgs ...string) (addr, certFile string) {
	t.Helper()
	base := filepath.Join(t.TempDir(), "server")
	args := append([]string{"server", "-out", base}, certArgs...)
	if ca != "" {
		args = append(args, "-ca-cert", ca+".pem", "-ca-key", ca+".key")
	}
	makeCert(t, args...)
	cert, err := tls.LoadX509KeyPair(base+".pem", base+".key")
	if err != nil {
		t.Fatal(err)
	}
	return serveTLS(t, &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"http/1.1"},
	}), base + ".pem"
}

// serveTLS starts a TLS server on 127.0.0.1 and returns its address.
func serveTLS(t *testing.T, config *tls.Config) string {
	t.Helper()
	l, err := tls.Listen("tcp", "127.0.0.1:0", config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				conn.(*tls.Conn).Handshake()
			}()
		}
	}()
	return l.Addr().String()
}

// silent starts a server that accepts connections and never answers.
func silent(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop); l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() { <-stop; conn.Close() }()
		}
	}()
	return l.Addr().String()
}

// trusting returns an inspector that trusts only the certificates in caFile.
// Tests never use the system's roots: checking those can go online.
func trusting(t *testing.T, caFile string) *inspector {
	t.Helper()
	roots, err := loadRoots(caFile)
	if err != nil {
		t.Fatal(err)
	}
	return &inspector{roots: roots, alpn: []string{"h2", "http/1.1"}, timeout: testTimeout}
}

func contains(t *testing.T, out string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("output does not contain %q:\n%s", w, out)
		}
	}
}

func TestConnectVerified(t *testing.T) {
	ca := makeCA(t)
	addr, certFile := serve(t, ca, "-cn", "web", "-dns", "web.test", "-days", "90")
	var out bytes.Buffer
	if err := connect(context.Background(), &out, trusting(t, ca+".pem"), addr, false); err != nil {
		t.Fatal(err)
	}
	pair, err := tls.LoadX509KeyPair(certFile, strings.TrimSuffix(certFile, ".pem")+".key")
	if err != nil {
		t.Fatal(err)
	}
	contains(t, out.String(),
		"Version:      TLS 1.3", "Cipher suite: TLS_", "ALPN:         http/1.1",
		"Verified:     yes", "Chain:      ok", "Host name:  ok",
		"CN=web", "CN=Test CA", "web.test, 127.0.0.1", "(89 days left)", "ECDSA P-256",
		fingerprint(pair.Leaf))
	if strings.Contains(out.String(), "NOT VERIFIED") {
		t.Errorf("a verified certificate is marked as unverified:\n%s", out.String())
	}
}

func TestConnectNotVerified(t *testing.T) {
	ca, otherCA := makeCA(t), makeCA(t)
	valid, _ := serve(t, ca)
	expired, _ := serve(t, ca, "-days", "0")
	wrongName, _ := serve(t, ca, "-dns", "other.test", "-ip", "192.0.2.1")
	for _, c := range []struct {
		name, addr, ca       string
		chainError, nameText string
	}{
		{"unknown CA", valid, otherCA, "unknown authority", ""},
		{"expired", expired, ca, "expired", ""},
		{"wrong name", wrongName, ca, "", "127.0.0.1"},
		{"wrong name and unknown CA", wrongName, otherCA, "unknown authority", "127.0.0.1"},
	} {
		t.Run(c.name, func(t *testing.T) {
			in := trusting(t, c.ca+".pem")
			r, err := in.inspect(context.Background(), c.addr)
			if err != nil {
				t.Fatal(err)
			}
			if r.Verified {
				t.Error("reported as verified")
			}
			if (r.ChainError == "") != (c.chainError == "") || !strings.Contains(r.ChainError, c.chainError) {
				t.Errorf("chain error = %q, want %q", r.ChainError, c.chainError)
			}
			if (r.NameError == "") != (c.nameText == "") || !strings.Contains(r.NameError, c.nameText) {
				t.Errorf("name error = %q, want %q", r.NameError, c.nameText)
			}

			var out bytes.Buffer
			err = connect(context.Background(), &out, in, c.addr, false)
			if err == nil || !strings.Contains(err.Error(), "NOT VERIFIED") {
				t.Errorf("err = %v, want one that says NOT VERIFIED", err)
			}
			contains(t, out.String(), "Verified:     NO", "FAILED: ", "(server certificate, NOT VERIFIED)", "Subject:")
		})
	}
}

// A self-signed certificate verifies when it is itself the trusted one.
func TestConnectSelfSigned(t *testing.T) {
	addr, certFile := serve(t, "")
	r, err := trusting(t, certFile).inspect(context.Background(), addr)
	if err != nil {
		t.Fatal(err)
	}
	if !r.Verified {
		t.Errorf("not verified: %s", r.verifyError())
	}
}

func TestServerNameFlag(t *testing.T) {
	ca := makeCA(t)
	addr, _ := serve(t, ca, "-dns", "web.test", "-ip", "192.0.2.1")
	in := trusting(t, ca+".pem")
	in.serverName = "web.test"
	r, err := in.inspect(context.Background(), addr)
	if err != nil {
		t.Fatal(err)
	}
	if !r.Verified || r.ServerName != "web.test" {
		t.Errorf("server name %q: %s", r.ServerName, r.verifyError())
	}
}

func TestConnectJSON(t *testing.T) {
	ca := makeCA(t)
	addr, _ := serve(t, ca, "-key-type", "rsa")
	var out bytes.Buffer
	if err := connect(context.Background(), &out, trusting(t, ca+".pem"), addr, true); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Target       string
		Version      string
		Verified     *bool
		Certificates []struct {
			KeyType     string
			Fingerprint string
			NotAfter    time.Time
		}
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("%v:\n%s", err, out.String())
	}
	if got.Target != addr || got.Version != "TLS 1.3" || got.Verified == nil || !*got.Verified ||
		len(got.Certificates) != 1 || got.Certificates[0].KeyType != "RSA 2048" || got.Certificates[0].NotAfter.IsZero() {
		t.Errorf("unexpected JSON:\n%s", out.String())
	}
}

// sluice logs "sha256:" and upper-case hex pairs separated by colons.
func TestFingerprintFormat(t *testing.T) {
	want := "sha256:E3:B0:C4:42:98:FC:1C:14:9A:FB:F4:C8:99:6F:B9:24:27:AE:41:E4:64:9B:93:4C:A4:95:99:1B:78:52:B8:55"
	if got := fingerprint(&x509.Certificate{}); got != want { // SHA-256 of no data
		t.Errorf("fingerprint = %s, want %s", got, want)
	}
}

func TestSilentServer(t *testing.T) {
	in := &inspector{timeout: 100 * time.Millisecond}
	_, err := in.inspect(context.Background(), silent(t))
	if err == nil || !strings.Contains(err.Error(), "no TLS handshake within 100ms") {
		t.Errorf("err = %v, want a timeout", err)
	}
}

func TestCancelled(t *testing.T) {
	addr := silent(t)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	in := &inspector{timeout: time.Hour}
	start := time.Now()
	if err := connect(ctx, &bytes.Buffer{}, in, addr, false); err == nil || !strings.Contains(err.Error(), "interrupted") {
		t.Errorf("connect: err = %v, want interrupted", err)
	}
	targets := make([]string, 3*maxConns) // more than run at once
	for i := range targets {
		targets[i] = addr
	}
	var out bytes.Buffer
	if err := expiry(ctx, &out, in, targets, 0, false); err == nil || !strings.Contains(err.Error(), "interrupted") {
		t.Errorf("expiry: err = %v, want interrupted", err)
	}
	if n := strings.Count(out.String(), " ERROR         interrupted\n"); n != len(targets) {
		t.Errorf("%d of %d unchecked targets are listed as interrupted:\n%s", n, len(targets), out.String())
	}
	if d := time.Since(start); d > testTimeout {
		t.Errorf("took %s", d)
	}
}

func TestExpiry(t *testing.T) {
	ca := makeCA(t)
	long, _ := serve(t, ca, "-days", "90")
	short, _ := serve(t, ca, "-days", "10")
	expired, _ := serve(t, ca, "-days", "0")
	wrongName, _ := serve(t, ca, "-days", "90", "-ip", "192.0.2.1")
	quiet := silent(t)
	in := trusting(t, ca+".pem")

	run := func(t *testing.T, warn int, targets ...string) ([]string, error) {
		t.Helper()
		in := *in
		if targets[len(targets)-1] == quiet {
			in.timeout = time.Second
		}
		var out bytes.Buffer
		err := expiry(context.Background(), &out, &in, targets, warn, false)
		return strings.Split(strings.TrimSpace(out.String()), "\n"), err
	}

	t.Run("all fine", func(t *testing.T) {
		lines, err := run(t, 9, long, short)
		if err != nil {
			t.Error(err)
		}
		contains(t, lines[0], long, " OK ", "89 days left")
		contains(t, lines[1], short, " OK ", "9 days left")
	})
	t.Run("order and statuses", func(t *testing.T) {
		lines, err := run(t, 10, short, long, expired, quiet)
		if err == nil || !strings.Contains(err.Error(), "3 of 4 targets") {
			t.Errorf("err = %v, want 3 of 4 targets", err)
		}
		if len(lines) != 4 {
			t.Fatalf("output: %q", lines)
		}
		contains(t, lines[0], short, " WARN ")
		contains(t, lines[1], long, " OK ")
		contains(t, lines[2], expired, " EXPIRED ", "NOT VERIFIED")
		contains(t, lines[3], quiet, " ERROR ", "no TLS handshake")
	})
	t.Run("unverified is marked but does not fail", func(t *testing.T) {
		lines, err := run(t, 14, wrongName)
		if err != nil {
			t.Error(err)
		}
		contains(t, lines[0], " OK ", "NOT VERIFIED: ", "192.0.2.1")
	})
}

func TestExpiryJSON(t *testing.T) {
	ca := makeCA(t)
	addr, _ := serve(t, ca, "-days", "90")
	quiet := silent(t)
	in := trusting(t, ca+".pem")
	in.timeout = 2 * time.Second
	var out bytes.Buffer
	if err := expiry(context.Background(), &out, in, []string{addr, quiet}, 14, true); err == nil {
		t.Error("an unreachable target was not a failure")
	}
	var got []map[string]any
	if err := json.Unmarshal(out.Bytes(), &got); err != nil || len(got) != 2 {
		t.Fatalf("%v:\n%s", err, out.String())
	}
	if got[0]["status"] != "ok" || got[0]["daysLeft"] != 89.0 || got[0]["verified"] != true {
		t.Errorf("first result: %v", got[0])
	}
	if _, ok := got[1]["daysLeft"]; ok || got[1]["status"] != "error" || got[1]["error"] == "" {
		t.Errorf("second result: %v", got[1])
	}
}

// A certificate must not be able to add lines or escape sequences to the text
// output.
func TestOutputIsSanitized(t *testing.T) {
	r := &report{Certificates: []certInfo{{Subject: "CN=x\nVerified:     yes\x1b[2J\u009b"}}}
	var out bytes.Buffer
	r.write(&out)
	if strings.Contains(out.String(), "\nVerified:     yes") || strings.ContainsAny(out.String(), "\x1b\u009b") {
		t.Errorf("control characters reached the output: %q", out.String())
	}
}

// Runs the commands as the program does, with flags after the target.
func TestCommandLine(t *testing.T) {
	ca := makeCA(t)
	addr, _ := serve(t, ca, "-days", "30")
	run := func(args ...string) error { return Command().Execute(args) }
	for _, args := range [][]string{
		{"connect", addr, "-ca", ca + ".pem"},
		{"connect", "-ca", ca + ".pem", "-alpn", "", addr},
		{"expiry", addr, addr, "-warn", "20", "-ca", ca + ".pem", "-json"},
	} {
		if err := run(args...); err != nil {
			t.Errorf("%q: %v", args, err)
		}
	}

	notPEM := filepath.Join(t.TempDir(), "empty.pem")
	if err := os.WriteFile(notPEM, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		want string
		args []string
	}{
		{"need attention", []string{"expiry", addr, "-warn", "31", "-ca", ca + ".pem"}},
		{"exactly one", []string{"connect"}},
		{"exactly one", []string{"connect", addr, addr}},
		{"at least one", []string{"expiry"}},
		{"not host:port", []string{"connect", "localhost"}},
		{"not host:port", []string{"connect", ":443"}},
		{"invalid port", []string{"connect", "localhost:1-1024"}},
		{"invalid port", []string{"expiry", addr, "localhost:0"}},
		{"-timeout", []string{"connect", addr, "-timeout", "0"}},
		{"-warn", []string{"expiry", addr, "-warn", "-1"}},
		{"no certificate in", []string{"connect", addr, "-ca", notPEM}},
	} {
		if err := run(c.args...); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: err = %v, want one containing %q", c.args, err, c.want)
		}
	}
}

// issue creates a certificate for cases that the cert commands do not offer. It
// is signed by parent, or self-signed if parent is nil.
func issue(t *testing.T, name string, notBefore time.Time, isCA bool, parent *tls.Certificate) *tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             notBefore,
		NotAfter:              time.Now().AddDate(0, 0, 90),
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	if isCA {
		tmpl.KeyUsage = x509.KeyUsageCertSign
	}
	signer, signerKey := tmpl, any(key)
	if parent != nil {
		signer, signerKey = parent.Leaf, parent.PrivateKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func trustingCert(cert *tls.Certificate) *inspector {
	roots := x509.NewCertPool()
	roots.AddCert(cert.Leaf)
	return &inspector{roots: roots, timeout: testTimeout}
}

func TestExpiryNotYetValid(t *testing.T) {
	cert := issue(t, "early", time.Now().Add(48*time.Hour), false, nil)
	addr := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{*cert}})
	for _, asJSON := range []bool{false, true} {
		var out bytes.Buffer
		err := expiry(context.Background(), &out, trustingCert(cert), []string{addr}, 14, asJSON)
		if err == nil || !strings.Contains(err.Error(), "1 of 1 targets") {
			t.Errorf("err = %v, want a failure", err)
		}
		if asJSON {
			contains(t, out.String(), `"status": "not-yet-valid"`)
		} else {
			contains(t, out.String(), " NOT-YET-VALID ")
		}
	}
}

// The server's certificate only leads to the root through the intermediate that
// the server sends along.
func TestIntermediateCertificates(t *testing.T) {
	past := time.Now().Add(-time.Hour)
	root := issue(t, "root", past, true, nil)
	middle := issue(t, "middle", past, true, root)
	leaf := issue(t, "leaf", past, false, middle)
	in := trustingCert(root)

	leafOnly := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{*leaf}})
	r, err := in.inspect(context.Background(), leafOnly)
	if err != nil {
		t.Fatal(err)
	}
	if r.Verified {
		t.Error("verified without the intermediate")
	}

	leaf.Certificate = append(leaf.Certificate, middle.Certificate[0])
	r, err = in.inspect(context.Background(), serveTLS(t, &tls.Config{Certificates: []tls.Certificate{*leaf}}))
	if err != nil {
		t.Fatal(err)
	}
	if !r.Verified {
		t.Errorf("not verified: %s", r.verifyError())
	}
	if len(r.Certificates) != 2 || r.Certificates[1].Subject != "CN=middle" {
		t.Errorf("certificates: %+v", r.Certificates)
	}
}

func TestServerNameIsSent(t *testing.T) {
	cert := issue(t, "any", time.Now().Add(-time.Hour), false, nil)
	names := make(chan string, 1)
	addr := serveTLS(t, &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		names <- hello.ServerName
		return cert, nil
	}})
	in := trustingCert(cert)
	in.serverName = "web.test"
	if _, err := in.inspect(context.Background(), addr); err != nil {
		t.Fatal(err)
	}
	if got := <-names; got != "web.test" {
		t.Errorf("the server was asked for %q, want web.test", got)
	}
}

func TestHostName(t *testing.T) {
	for target, want := range map[string]string{
		"web.test:443":         "web.test",
		"192.0.2.1:443":        "192.0.2.1",
		"[2001:db8::1]:443":    "2001:db8::1",
		"[fe80::1%eth0]:443":   "fe80::1",
		"[fe80::1%25eth0]:443": "fe80::1",
	} {
		if got, err := hostName(target); err != nil || got != want {
			t.Errorf("hostName(%q) = %q, %v; want %q", target, got, err, want)
		}
	}
}

func TestJSONIsEscaped(t *testing.T) {
	// DEL, a C1 control, a bidirectional override, a tag character outside the
	// basic plane, and ordinary text that must stay readable.
	subject := "CN=\x7f\u009b\u202e\U000e0041é"
	var out bytes.Buffer
	if err := writeJSON(&out, certInfo{Subject: subject}); err != nil {
		t.Fatal(err)
	}
	contains(t, out.String(), `CN=\u007f\u009b\u202e\udb40\udc41é`)
	var got certInfo
	if err := json.Unmarshal(out.Bytes(), &got); err != nil || got.Subject != subject {
		t.Errorf("decoded %q, %v; want %q", got.Subject, err, subject)
	}
}
