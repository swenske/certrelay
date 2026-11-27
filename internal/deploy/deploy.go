// Package deploy pushes certificates to receivers over SSH, with pinned host keys.
package deploy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"gitlab.sw-servers.net/swenske/certrelay/internal/bundle"
)

// Target is where to connect.
type Target struct {
	Host    string
	Port    int
	User    string
	HostKey string // authorized_keys format
}

// Client holds the SSH identity.
type Client struct {
	Signer  ssh.Signer
	Timeout time.Duration
}

// LoadSigner reads an OpenSSH private key (unencrypted: it is read unattended).
func LoadSigner(path string) (ssh.Signer, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	s, err := ssh.ParsePrivateKey(b)
	if err != nil {
		var pe *ssh.PassphraseMissingError
		if errors.As(err, &pe) {
			return nil, fmt.Errorf("%s is protected by a passphrase: certrelay needs an unattended key", path)
		}
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}

// PublicKey returns the client's public key in authorized_keys format.
func (c *Client) PublicKey(comment string) string {
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(c.Signer.PublicKey())))
	if comment != "" {
		line += " " + comment
	}
	return line
}

func hostKeyAlgorithms(pub ssh.PublicKey) []string {
	if pub.Type() == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	}
	return []string{pub.Type()}
}

func (c *Client) dial(ctx context.Context, t Target, cb ssh.HostKeyCallback, algos []string) (*ssh.Client, error) {
	timeout := c.Timeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	addr := net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(timeout))
	}
	cfg := &ssh.ClientConfig{
		User:              t.User,
		HostKeyCallback:   cb,
		HostKeyAlgorithms: algos,
		Timeout:           timeout,
		ClientVersion:     "SSH-2.0-certrelay",
	}
	if c.Signer != nil {
		cfg.Auth = []ssh.AuthMethod{ssh.PublicKeys(c.Signer)}
	}
	sc, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return ssh.NewClient(sc, chans, reqs), nil
}

// Send runs the receiver on t with req and returns its response.
func (c *Client) Send(ctx context.Context, t Target, req *bundle.Request) (*bundle.Response, error) {
	pinned, _, _, _, err := ssh.ParseAuthorizedKey([]byte(t.HostKey))
	if err != nil {
		return nil, fmt.Errorf("host_key: %w", err)
	}
	cb := func(_ string, _ net.Addr, key ssh.PublicKey) error {
		if !bytes.Equal(key.Marshal(), pinned.Marshal()) {
			return fmt.Errorf("host key mismatch: %s presented %s, pinned %s", t.Host, ssh.FingerprintSHA256(key), ssh.FingerprintSHA256(pinned))
		}
		return nil
	}
	cl, err := c.dial(ctx, t, cb, hostKeyAlgorithms(pinned))
	if err != nil {
		return nil, err
	}
	defer cl.Close()
	sess, err := cl.NewSession()
	if err != nil {
		return nil, err
	}
	defer sess.Close()

	req.Version = bundle.ProtocolVersion
	in, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	var stdout, stderr limitedBuffer
	stdout.max, stderr.max = 1<<20, 16<<10
	sess.Stdin = bytes.NewReader(in)
	sess.Stdout = &stdout
	sess.Stderr = &stderr
	// The forced command on the target ignores what we ask for; name it anyway.
	runErr := sess.Run("certrelay receive")

	var resp bundle.Response
	if err := json.Unmarshal(stdout.Bytes(), &resp); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		if runErr != nil {
			return nil, fmt.Errorf("receiver did not answer (%v): %s", runErr, truncate(msg, 400))
		}
		return nil, fmt.Errorf("receiver answer is not JSON: %s", truncate(msg, 400))
	}
	return &resp, nil
}

// ScannedKey is a host key the server presented.
type ScannedKey struct {
	Line        string // authorized_keys format, ready for host_key
	Fingerprint string // SHA256:...
	Type        string
}

// Scan connects without trusting anything and reports the host keys offered,
// strongest first. The user compares a fingerprint before pinning one.
func (c *Client) Scan(ctx context.Context, t Target) ([]ScannedKey, error) {
	var out []ScannedKey
	var lastErr error
	for _, algo := range []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoRSASHA512} {
		var got ssh.PublicKey
		cb := func(_ string, _ net.Addr, key ssh.PublicKey) error {
			got = key
			return errScanned
		}
		_, err := c.dial(ctx, t, cb, []string{algo})
		if got == nil {
			lastErr = err
			continue
		}
		out = append(out, ScannedKey{
			Line:        strings.TrimSpace(string(ssh.MarshalAuthorizedKey(got))),
			Fingerprint: ssh.FingerprintSHA256(got),
			Type:        got.Type(),
		})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no host key read from %s: %v", t.Host, lastErr)
	}
	return out, nil
}

var errScanned = errors.New("host key read")

// Fingerprint returns the SHA256 fingerprint of an authorized_keys line.
func Fingerprint(line string) string {
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		sum := sha256.Sum256([]byte(line))
		return "invalid:" + base64.RawStdEncoding.EncodeToString(sum[:6])
	}
	return ssh.FingerprintSHA256(k)
}

type limitedBuffer struct {
	bytes.Buffer
	max int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if room := b.max - b.Len(); room < len(p) {
		if room > 0 {
			b.Buffer.Write(p[:room])
		}
		return n, nil
	}
	b.Buffer.Write(p)
	return n, nil
}

var _ io.Writer = (*limitedBuffer)(nil)

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}
