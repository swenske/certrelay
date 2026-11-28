package verify

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/textproto"
	"strings"
	"testing"
	"time"

	"gitlab.sw-servers.net/swenske/certrelay/internal/bundle"
	"gitlab.sw-servers.net/swenske/certrelay/internal/testpki"
)

func testCert(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	fc, key := testpki.New(t).Issue(t, []string{"mail.example.net"}, 90*24*time.Hour)
	cert, err := tls.X509KeyPair(fc, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return cert, bundle.Serial(leaf)
}

func listen(t *testing.T, serve func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serve(conn)
		}
	}()
	return ln.Addr().String()
}

// fakeSMTP is just enough of a mail server: greeting, EHLO, STARTTLS (when
// offered), QUIT.
func fakeSMTP(cert tls.Certificate, offerStartTLS bool) func(net.Conn) {
	return func(conn net.Conn) {
		defer func() { _ = conn.Close() }()
		tp := textproto.NewConn(conn)
		_ = tp.PrintfLine("220 mail.example.net ESMTP test")
		upgraded := false
		for {
			line, err := tp.ReadLine()
			if err != nil {
				return
			}
			switch cmd := strings.ToUpper(line); {
			case strings.HasPrefix(cmd, "EHLO "):
				if offerStartTLS && !upgraded {
					_ = tp.PrintfLine("250-mail.example.net")
					_ = tp.PrintfLine("250 STARTTLS")
				} else {
					_ = tp.PrintfLine("250 mail.example.net")
				}
			case cmd == "STARTTLS" && offerStartTLS && !upgraded:
				_ = tp.PrintfLine("220 2.0.0 ready")
				tc := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
				if tc.Handshake() != nil {
					return
				}
				conn, tp, upgraded = tc, textproto.NewConn(tc), true
			case cmd == "QUIT":
				_ = tp.PrintfLine("221 2.0.0 bye")
				return
			default:
				_ = tp.PrintfLine("502 5.5.2 not here")
			}
		}
	}
}

func TestServedTLS(t *testing.T) {
	cert, serial := testCert(t)
	addr := listen(t, func(conn net.Conn) {
		tc := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
		_ = tc.Handshake()
		_ = tc.Close()
	})
	got, err := Wait(context.Background(), addr, "mail.example.net", "", serial, 0)
	if err != nil || got != serial {
		t.Fatalf("got %q, %v; want %s", got, err, serial)
	}
}

func TestServedSMTPStartTLS(t *testing.T) {
	cert, serial := testCert(t)
	addr := listen(t, fakeSMTP(cert, true))
	got, err := Wait(context.Background(), addr, "mail.example.net", StartTLSSMTP, serial, 0)
	if err != nil || got != serial {
		t.Fatalf("got %q, %v; want %s", got, err, serial)
	}
	// TLS from the first byte against a mail server fails, it does not hang.
	if _, err := Served(context.Background(), addr, "mail.example.net", ""); err == nil {
		t.Fatal("a TLS handshake against a plain SMTP greeting must fail")
	}
}

func TestServedSMTPWithoutStartTLS(t *testing.T) {
	cert, _ := testCert(t)
	addr := listen(t, fakeSMTP(cert, false))
	_, err := Served(context.Background(), addr, "mail.example.net", StartTLSSMTP)
	if err == nil || !strings.Contains(err.Error(), "does not offer STARTTLS") {
		t.Fatalf("want a STARTTLS refusal, got %v", err)
	}
}

func TestServedUnknownStartTLS(t *testing.T) {
	if _, err := Served(context.Background(), "127.0.0.1:1", "x", "imap"); err == nil || !strings.Contains(err.Error(), "unknown starttls") {
		t.Fatalf("got %v", err)
	}
}
