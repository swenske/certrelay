// Package bundle holds what certrelay and its receivers exchange over SSH,
// and the certificate helpers both sides share.
package bundle

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ProtocolVersion is bumped when Request or Response change incompatibly.
const ProtocolVersion = 1

// Actions a Request can carry.
const (
	ActionInstall = "install"
	ActionStatus  = "status"
)

// Request is the single JSON document certrelay writes to the receiver's stdin.
type Request struct {
	Version     int    `json:"version"`
	Action      string `json:"action"`
	Certificate string `json:"certificate"`         // the name both sides know it by
	FullChain   string `json:"fullchain,omitempty"` // PEM: the leaf, then its intermediates
	Key         string `json:"key,omitempty"`       // PEM private key
	Force       bool   `json:"force,omitempty"`     // install and reload even when nothing changed
}

// Response is the single JSON document the receiver writes to stdout.
type Response struct {
	Version    int           `json:"version"`
	Receiver   string        `json:"receiver"` // receiver build version
	OK         bool          `json:"ok"`
	Error      string        `json:"error,omitempty"`
	Changed    bool          `json:"changed"`
	Serial     string        `json:"serial,omitempty"`
	NotAfter   time.Time     `json:"not_after,omitzero"`
	Files      []FileResult  `json:"files,omitempty"`
	Reload     *ReloadResult `json:"reload,omitempty"`
	RolledBack bool          `json:"rolled_back,omitempty"`
	Status     []CertStatus  `json:"status,omitempty"`
}

// FileResult reports one installed file.
type FileResult struct {
	Path    string `json:"path"`
	Changed bool   `json:"changed"`
	Backup  string `json:"backup,omitempty"`
}

// ReloadResult reports the reload command the receiver ran.
type ReloadResult struct {
	Command  []string `json:"command"`
	ExitCode int      `json:"exit_code"`
	Output   string   `json:"output,omitempty"`
	Seconds  float64  `json:"seconds"`
}

// CertStatus describes what a receiver currently has on disk for one certificate.
type CertStatus struct {
	Name  string       `json:"name"`
	Files []FileStatus `json:"files"`
}

// FileStatus is one file of a CertStatus.
type FileStatus struct {
	Path     string    `json:"path"`
	Content  string    `json:"content"`
	Serial   string    `json:"serial,omitempty"`
	NotAfter time.Time `json:"not_after,omitzero"`
	Error    string    `json:"error,omitempty"`
}

// Parsed is a certificate with its chain and key, decoded and checked to belong together.
type Parsed struct {
	Leaf          *x509.Certificate
	Intermediates []*x509.Certificate
	Key           crypto.Signer
	KeyPEM        []byte // PKCS#8
}

// Parse decodes a full chain and its key and checks that the key is the leaf's.
func Parse(fullchain, key []byte) (*Parsed, error) {
	certs, err := ParseCertificates(fullchain)
	if err != nil {
		return nil, err
	}
	signer, err := ParseKey(key)
	if err != nil {
		return nil, err
	}
	if !KeyMatches(certs[0], signer) {
		return nil, errors.New("the private key does not belong to the certificate")
	}
	der, err := x509.MarshalPKCS8PrivateKey(signer)
	if err != nil {
		return nil, fmt.Errorf("encode key: %w", err)
	}
	return &Parsed{
		Leaf:          certs[0],
		Intermediates: certs[1:],
		Key:           signer,
		KeyPEM:        pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}),
	}, nil
}

// ParseCertificates decodes every CERTIFICATE block, in order.
func ParseCertificates(data []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse certificate: %w", err)
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, errors.New("no certificate found")
	}
	return certs, nil
}

// ParseKey decodes the first private key block (PKCS#8, PKCS#1 or SEC 1).
func ParseKey(data []byte) (crypto.Signer, error) {
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return nil, errors.New("no private key found")
		}
		switch block.Type {
		case "PRIVATE KEY":
			k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("parse PKCS#8 key: %w", err)
			}
			s, ok := k.(crypto.Signer)
			if !ok {
				return nil, errors.New("unsupported private key type")
			}
			return s, nil
		case "EC PRIVATE KEY":
			return x509.ParseECPrivateKey(block.Bytes)
		case "RSA PRIVATE KEY":
			return x509.ParsePKCS1PrivateKey(block.Bytes)
		}
	}
}

// KeyMatches reports whether key is the private half of cert's public key.
func KeyMatches(cert *x509.Certificate, key crypto.Signer) bool {
	a, err1 := x509.MarshalPKIXPublicKey(cert.PublicKey)
	b, err2 := x509.MarshalPKIXPublicKey(key.Public())
	return err1 == nil && err2 == nil && bytes.Equal(a, b)
}

// Serial formats a certificate serial the way openssl prints it (upper-case hex).
func Serial(c *x509.Certificate) string {
	b := c.SerialNumber.Bytes()
	if len(b) == 0 {
		return "00"
	}
	return strings.ToUpper(hex.EncodeToString(b))
}

// EncodeCertificates writes certificates as concatenated PEM blocks.
func EncodeCertificates(certs ...*x509.Certificate) []byte {
	var buf bytes.Buffer
	for _, c := range certs {
		_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	return buf.Bytes()
}

// FullChain returns the leaf followed by its intermediates, as PEM.
func (p *Parsed) FullChain() []byte {
	return EncodeCertificates(append([]*x509.Certificate{p.Leaf}, p.Intermediates...)...)
}

// MissingNames returns the required names absent from the certificate's SAN (case-insensitive).
func MissingNames(c *x509.Certificate, names []string) []string {
	have := map[string]bool{}
	for _, n := range c.DNSNames {
		have[strings.ToLower(n)] = true
	}
	var missing []string
	for _, n := range names {
		if !have[strings.ToLower(n)] {
			missing = append(missing, n)
		}
	}
	return missing
}
