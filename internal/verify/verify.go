// Package verify checks which certificate a TLS endpoint actually serves.
package verify

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"time"

	"gitlab.sw-servers.net/swenske/certrelay/internal/bundle"
)

// Served returns the leaf certificate address presents for serverName. The chain
// is not validated here: the caller compares the serial with the one it deployed.
func Served(ctx context.Context, address, serverName string) (*x509.Certificate, error) {
	d := tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 10 * time.Second},
		Config: &tls.Config{
			ServerName:         serverName,
			InsecureSkipVerify: true, //nolint:gosec // we compare the serial ourselves
			MinVersion:         tls.VersionTLS12,
		},
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	certs := conn.(*tls.Conn).ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil, errors.New("no certificate presented")
	}
	return certs[0], nil
}

// Wait polls address until it serves serial or wait elapses (reloads can take
// a few seconds, Plex restarts take longer). It returns the serial last seen.
func Wait(ctx context.Context, address, serverName, serial string, wait time.Duration) (string, error) {
	deadline := time.Now().Add(wait)
	var last string
	var lastErr error
	for {
		c, err := Served(ctx, address, serverName)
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
