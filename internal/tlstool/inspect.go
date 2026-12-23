package tlstool

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"strings"
	"time"
)

// inspector holds the settings for connecting to servers.
type inspector struct {
	serverName string         // empty: the target's host
	roots      *x509.CertPool // nil: the system's
	alpn       []string
	timeout    time.Duration
}

// report describes one TLS connection.
type report struct {
	Target      string `json:"target"`
	ServerName  string `json:"serverName"`
	Version     string `json:"version"`
	CipherSuite string `json:"cipherSuite"`
	ALPN        string `json:"alpn"`

	// Verified means that both checks passed: ChainError and NameError are
	// empty.
	Verified   bool   `json:"verified"`
	ChainError string `json:"chainError,omitempty"`
	NameError  string `json:"nameError,omitempty"`

	// Certificates is what the server sent, its own certificate first.
	Certificates []certInfo `json:"certificates"`
}

type certInfo struct {
	Subject     string    `json:"subject"`
	Issuer      string    `json:"issuer"`
	DNSNames    []string  `json:"dnsNames,omitempty"`
	IPAddresses []string  `json:"ipAddresses,omitempty"`
	NotBefore   time.Time `json:"notBefore"`
	NotAfter    time.Time `json:"notAfter"`
	DaysLeft    int       `json:"daysLeft"` // negative once expired
	KeyType     string    `json:"keyType"`
	Fingerprint string    `json:"fingerprint"`
}

func (r *report) verifyError() string {
	switch {
	case r.ChainError == "":
		return r.NameError
	case r.NameError == "":
		return r.ChainError
	default:
		return r.ChainError + "; " + r.NameError
	}
}

// inspect makes one TLS handshake with target, a valid host:port.
func (in *inspector) inspect(ctx context.Context, target string) (*report, error) {
	name := in.serverName
	if name == "" {
		var err error
		if name, err = hostName(target); err != nil {
			return nil, err
		}
	}

	hctx, cancel := context.WithTimeout(ctx, in.timeout)
	defer cancel()
	state, err := in.handshake(hctx, target, name)
	switch {
	case err == nil:
	case ctx.Err() != nil:
		return nil, errInterrupted
	case hctx.Err() != nil:
		return nil, fmt.Errorf("no TLS handshake within %s", in.timeout)
	default:
		return nil, err
	}

	chain := state.PeerCertificates
	if len(chain) == 0 {
		return nil, errors.New("the server sent no certificate")
	}
	r := &report{
		Target:      target,
		ServerName:  name,
		Version:     tls.VersionName(state.Version),
		CipherSuite: tls.CipherSuiteName(state.CipherSuite),
		ALPN:        state.NegotiatedProtocol,
	}
	if err := in.verifyChain(chain); err != nil {
		r.ChainError = err.Error()
	}
	if err := chain[0].VerifyHostname(name); err != nil {
		r.NameError = err.Error()
	}
	r.Verified = r.ChainError == "" && r.NameError == ""
	now := time.Now()
	for _, c := range chain {
		r.Certificates = append(r.Certificates, describe(c, now))
	}
	return r, nil
}

// hostName returns the host of target, without the zone of an IPv6 address: that
// is local to this machine and never part of a certificate.
func hostName(target string) (string, error) {
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		return "", err
	}
	name, _, _ := strings.Cut(host, "%")
	return name, nil
}

func (in *inspector) handshake(ctx context.Context, target, name string) (*tls.ConnectionState, error) {
	conn, err := new(net.Dialer).DialContext(ctx, "tcp", target)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	tc := tls.Client(conn, &tls.Config{
		ServerName: name,
		NextProtos: in.alpn,
		// Old versions are accepted so that they can be reported.
		MinVersion: tls.VersionTLS10,
		// The point is to show certificates that do not verify too. inspect
		// verifies them itself, and nothing is sent over the connection.
		InsecureSkipVerify: true,
	})
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("TLS handshake failed: %w", err)
	}
	state := tc.ConnectionState()
	tc.Close()
	return &state, nil
}

// verifyChain checks trust, validity and intended use, but not the name.
func (in *inspector) verifyChain(chain []*x509.Certificate) error {
	opts := x509.VerifyOptions{Roots: in.roots, Intermediates: x509.NewCertPool()}
	for _, c := range chain[1:] {
		opts.Intermediates.AddCert(c)
	}
	_, err := chain[0].Verify(opts)
	return err
}

func loadRoots(path string) (*x509.CertPool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("no certificate in %s", path)
	}
	return pool, nil
}

func describe(c *x509.Certificate, now time.Time) certInfo {
	info := certInfo{
		Subject:     c.Subject.String(),
		Issuer:      c.Issuer.String(),
		DNSNames:    c.DNSNames,
		NotBefore:   c.NotBefore,
		NotAfter:    c.NotAfter,
		DaysLeft:    int(math.Floor(c.NotAfter.Sub(now).Hours() / 24)),
		KeyType:     keyType(c),
		Fingerprint: fingerprint(c),
	}
	for _, ip := range c.IPAddresses {
		info.IPAddresses = append(info.IPAddresses, ip.String())
	}
	return info
}

func keyType(c *x509.Certificate) string {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case ed25519.PublicKey:
		return "Ed25519"
	default:
		return c.PublicKeyAlgorithm.String()
	}
}

// fingerprint returns the SHA-256 of the whole certificate in the format that
// sluice logs, so that the two can be compared as text.
func fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return "sha256:" + strings.ReplaceAll(fmt.Sprintf("% X", sum[:]), " ", ":")
}
