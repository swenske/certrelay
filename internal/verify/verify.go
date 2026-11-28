// Package verify checks which certificate a TLS endpoint actually serves.
package verify

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/smtp"
	"time"

	"gitlab.sw-servers.net/swenske/certrelay/internal/bundle"
)

// StartTLSSMTP makes Served speak SMTP and upgrade with STARTTLS before the
// handshake (a mail server on port 25 or 587).
const StartTLSSMTP = "smtp"

func tlsConfig(serverName string) *tls.Config {
	return &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true, //nolint:gosec // we compare the serial ourselves
		MinVersion:         tls.VersionTLS12,
	}
}

// Served returns the leaf certificate address presents for serverName. The chain
// is not validated here: the caller compares the serial with the one it deployed.
// starttls is "" for TLS from the first byte, or StartTLSSMTP.
func Served(ctx context.Context, address, serverName, starttls string) (*x509.Certificate, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var state tls.ConnectionState
	switch starttls {
	case "":
		d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 10 * time.Second}, Config: tlsConfig(serverName)}
		conn, err := d.DialContext(ctx, "tcp", address)
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		state = conn.(*tls.Conn).ConnectionState()
	case StartTLSSMTP:
		var err error
		if state, err = smtpStartTLS(ctx, address, serverName); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unknown starttls %q", starttls)
	}
	if len(state.PeerCertificates) == 0 {
		return nil, errors.New("no certificate presented")
	}
	return state.PeerCertificates[0], nil
}

// smtpStartTLS reads the greeting, says EHLO, upgrades with STARTTLS and quits.
func smtpStartTLS(ctx context.Context, address, serverName string) (tls.ConnectionState, error) {
	var none tls.ConnectionState
	conn, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", address)
	if err != nil {
		return none, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	host, _, _ := net.SplitHostPort(address)
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return none, fmt.Errorf("smtp greeting: %w", err)
	}
	defer c.Close()
	if err := c.Hello("localhost"); err != nil {
		return none, fmt.Errorf("smtp EHLO: %w", err)
	}
	if ok, _ := c.Extension("STARTTLS"); !ok {
		return none, errors.New("the server does not offer STARTTLS")
	}
	if err := c.StartTLS(tlsConfig(serverName)); err != nil {
		return none, fmt.Errorf("smtp STARTTLS: %w", err)
	}
	state, ok := c.TLSConnectionState()
	if !ok {
		return none, errors.New("smtp: no TLS after STARTTLS")
	}
	_ = c.Quit()
	return state, nil
}

// Wait polls address until it serves serial or wait elapses (reloads can take
// a few seconds, Plex restarts take longer). It returns the serial last seen.
func Wait(ctx context.Context, address, serverName, starttls, serial string, wait time.Duration) (string, error) {
	deadline := time.Now().Add(wait)
	var last string
	var lastErr error
	for {
		c, err := Served(ctx, address, serverName, starttls)
		if err == nil {
			last = bundle.Serial(c)
			if last == serial {
				return last, nil
			}
			lastErr = fmt.Errorf("serves serial %s, expected %s", last, serial)
		} else {
			lastErr = err
		}
		if time.Now().After(deadline) {
			return last, lastErr
		}
		select {
		case <-ctx.Done():
			return last, ctx.Err()
		case <-time.After(3 * time.Second):
		}
	}
}
