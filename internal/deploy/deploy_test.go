package deploy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"gitlab.sw-servers.net/swenske/certrelay/internal/bundle"
	"gitlab.sw-servers.net/swenske/certrelay/internal/receiver"
	"gitlab.sw-servers.net/swenske/certrelay/internal/testpki"
)

// sshServer runs the receiver for every exec request, like a forced command.
func sshServer(t *testing.T, rcv *receiver.Receiver, clientKey ssh.PublicKey) (addr string, hostKey ssh.PublicKey) {
	t.Helper()
	_, hk, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, err := ssh.NewSignerFromKey(hk)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(k.Marshal(), clientKey.Marshal()) {
				return nil, nil
			}
			return nil, ssh.ErrNoAuth
		},
	}
	cfg.AddHostKey(hostSigner)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveConn(c, cfg, rcv)
		}
	}()
	return ln.Addr().String(), hostSigner.PublicKey()
}

func serveConn(c net.Conn, cfg *ssh.ServerConfig, rcv *receiver.Receiver) {
	_, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		ch, creqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go func() {
			for r := range creqs {
				if r.Type != "exec" {
					_ = r.Reply(false, nil)
					continue
				}
				_ = r.Reply(true, nil)
				code := rcv.Serve(context.Background(), ch, ch)
				status := make([]byte, 4)
				binary.BigEndian.PutUint32(status, uint32(code))
				_, _ = ch.SendRequest("exit-status", false, status)
				_ = ch.Close()
				return
			}
		}()
	}
}

func setup(t *testing.T) (*Client, Target, *testpki.PKI, string) {
	t.Helper()
	_, ck, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(ck)
	pki := testpki.New(t)
	dir := t.TempDir()
	rcv := &receiver.Receiver{Version: "test", Roots: pki.Roots, Config: &receiver.Config{
		Certificates: map[string]*receiver.CertConfig{"example.net": {
			RequireNames: []string{"example.net"},
			Files:        []receiver.File{{Path: filepath.Join(dir, "fullchain+key.pem"), Content: receiver.ContentFullChainKey, Mode: "0600"}},
		}},
	}}
	addr, hk := sshServer(t, rcv, signer.PublicKey())
	host, port, _ := net.SplitHostPort(addr)
	var p int
	for _, ch := range port {
		p = p*10 + int(ch-'0')
	}
	tg := Target{Host: host, Port: p, User: "certrelay", HostKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hk)))}
	return &Client{Signer: signer, Timeout: 5 * time.Second}, tg, pki, dir
}

func TestSendInstallsThroughSSH(t *testing.T) {
	c, tg, pki, _ := setup(t)
	fc, key := pki.Issue(t, []string{"example.net"}, 90*24*time.Hour)
	resp, err := c.Send(context.Background(), tg, &bundle.Request{
		Action: bundle.ActionInstall, Certificate: "example.net", FullChain: string(fc), Key: string(key),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !resp.OK || !resp.Changed || resp.Receiver != "test" {
		t.Fatalf("%+v", resp)
	}
}

func TestSendRefusesAnotherHostKey(t *testing.T) {
	c, tg, _, _ := setup(t)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	os, _ := ssh.NewSignerFromKey(other)
	tg.HostKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(os.PublicKey())))
	_, err := c.Send(context.Background(), tg, &bundle.Request{Action: bundle.ActionStatus})
	if err == nil || !strings.Contains(err.Error(), "host key mismatch") {
		t.Fatalf("want a host key mismatch, got %v", err)
	}
}

func TestScanReportsThePinnableKey(t *testing.T) {
	c, tg, _, _ := setup(t)
	keys, err := c.Scan(context.Background(), tg)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || keys[0].Line != tg.HostKey || keys[0].Fingerprint != Fingerprint(tg.HostKey) {
		t.Fatalf("scan %+v, want %s", keys, tg.HostKey)
	}
}

func TestStatusThroughSSH(t *testing.T) {
	c, tg, pki, _ := setup(t)
	fc, key := pki.Issue(t, []string{"example.net"}, 90*24*time.Hour)
	if _, err := c.Send(context.Background(), tg, &bundle.Request{Action: bundle.ActionInstall, Certificate: "example.net", FullChain: string(fc), Key: string(key)}); err != nil {
		t.Fatal(err)
	}
	resp, err := c.Send(context.Background(), tg, &bundle.Request{Action: bundle.ActionStatus})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Status) != 1 || resp.Status[0].Files[0].Serial == "" {
		t.Fatalf("%+v", resp)
	}
}
