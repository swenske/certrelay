// Package store keeps certrelay's state in plain files under the state
// directory: the ACME account, the certificates (current and archived), the
// deployment state and an append-only history. Everything holding a key is 0600.
package store

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"gitlab.sw-servers.net/swenske/certrelay/internal/bundle"
)

// Store is the state directory.
type Store struct {
	dir string
	mu  sync.Mutex
}

// Open creates the directory layout if needed.
func Open(dir string) (*Store, error) {
	for _, d := range []string{dir, filepath.Join(dir, "account"), filepath.Join(dir, "certs")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}
	return &Store{dir: dir}, nil
}

// Dir is the state directory.
func (s *Store) Dir() string { return s.dir }

// Lock takes the exclusive lock that serialises renewals and deployments
// between the server and the command line.
func (s *Store) Lock() (func(), error) {
	f, err := os.OpenFile(filepath.Join(s.dir, ".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

// ---- certificates

// CertMeta describes a stored certificate.
type CertMeta struct {
	Name       string    `json:"name"`
	Domains    []string  `json:"domains"`
	Serial     string    `json:"serial"`
	Issuer     string    `json:"issuer"`
	NotBefore  time.Time `json:"not_before"`
	NotAfter   time.Time `json:"not_after"`
	KeyType    string    `json:"key_type"`
	ObtainedAt time.Time `json:"obtained_at"`
	Source     string    `json:"source"` // acme or import
	CertURL    string    `json:"cert_url,omitempty"`
}

// Cert is a stored certificate with its key.
type Cert struct {
	Meta      CertMeta
	FullChain []byte
	Key       []byte
}

// Lifetime is the certificate's total validity.
func (m *CertMeta) Lifetime() time.Duration { return m.NotAfter.Sub(m.NotBefore) }

// KeyTypeOf names a key the way the configuration does (ec256, rsa2048...).
func KeyTypeOf(k crypto.PublicKey) string {
	switch k := k.(type) {
	case *ecdsa.PublicKey:
		return fmt.Sprintf("ec%d", k.Curve.Params().BitSize)
	case interface{ Size() int }:
		return fmt.Sprintf("rsa%d", k.Size()*8)
	}
	return "unknown"
}

// SaveCert stores a new current certificate, archiving the previous one.
func (s *Store) SaveCert(name string, fullchain, key []byte, source, certURL string) (*CertMeta, error) {
	p, err := bundle.Parse(fullchain, key)
	if err != nil {
		return nil, err
	}
	meta := CertMeta{
		Name:       name,
		Domains:    p.Leaf.DNSNames,
		Serial:     bundle.Serial(p.Leaf),
		Issuer:     p.Leaf.Issuer.CommonName,
		NotBefore:  p.Leaf.NotBefore,
		NotAfter:   p.Leaf.NotAfter,
		KeyType:    KeyTypeOf(p.Leaf.PublicKey),
		ObtainedAt: time.Now().UTC(),
		Source:     source,
		CertURL:    certURL,
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	dir := filepath.Join(s.dir, "certs", name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if old, err := os.ReadFile(filepath.Join(dir, "meta.json")); err == nil {
		var om CertMeta
		if json.Unmarshal(old, &om) == nil && om.Serial != "" && om.Serial != meta.Serial {
			arch := filepath.Join(dir, "archive", om.ObtainedAt.UTC().Format("20060102T150405Z")+"-"+om.Serial)
			if err := os.MkdirAll(arch, 0o700); err == nil {
				for _, f := range []string{"fullchain.pem", "key.pem", "meta.json"} {
					_ = os.Rename(filepath.Join(dir, f), filepath.Join(arch, f))
				}
			}
			s.pruneArchive(filepath.Join(dir, "archive"), 3)
		}
	}
	metaJSON, _ := json.MarshalIndent(meta, "", "  ")
	for _, f := range []struct {
		name string
		data []byte
	}{{"fullchain.pem", p.FullChain()}, {"key.pem", p.KeyPEM}, {"meta.json", metaJSON}} {
		if err := WriteFile(filepath.Join(dir, f.name), f.data, 0o600); err != nil {
			return nil, err
		}
	}
	return &meta, nil
}

func (s *Store) pruneArchive(dir string, keep int) {
	entries, _ := os.ReadDir(dir)
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for len(names) > keep {
		_ = os.RemoveAll(filepath.Join(dir, names[0]))
		names = names[1:]
	}
}

// Cert returns the current certificate called name, or nil if there is none yet.
func (s *Store) Cert(name string) (*Cert, error) {
	dir := filepath.Join(s.dir, "certs", name)
	metaJSON, err := os.ReadFile(filepath.Join(dir, "meta.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	c := &Cert{}
	if err := json.Unmarshal(metaJSON, &c.Meta); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if c.FullChain, err = os.ReadFile(filepath.Join(dir, "fullchain.pem")); err != nil {
		return nil, err
	}
	if c.Key, err = os.ReadFile(filepath.Join(dir, "key.pem")); err != nil {
		return nil, err
	}
	return c, nil
}

// Archived lists the archived versions of a certificate, newest first.
func (s *Store) Archived(name string) []CertMeta {
	dir := filepath.Join(s.dir, "certs", name, "archive")
	entries, _ := os.ReadDir(dir)
	var out []CertMeta
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(dir, e.Name(), "meta.json"))
		if err != nil {
			continue
		}
		var m CertMeta
		if json.Unmarshal(b, &m) == nil {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ObtainedAt.After(out[j].ObtainedAt) })
	return out
}

// ---- ACME account

// AccountKey returns the ACME account key, creating it on first use.
func (s *Store) AccountKey() (crypto.Signer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	path := filepath.Join(s.dir, "account", "key.pem")
	if data, err := os.ReadFile(path); err == nil {
		return bundle.ParseKey(data)
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	if err := WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	return k, nil
}

// Registration returns the saved ACME registration (raw JSON), or nil.
func (s *Store) Registration(directory string) []byte {
	b, err := os.ReadFile(s.registrationPath(directory))
	if err != nil {
		return nil
	}
	return b
}

// SaveRegistration keeps the ACME registration for a directory URL.
func (s *Store) SaveRegistration(directory string, raw []byte) error {
	return WriteFile(s.registrationPath(directory), raw, 0o600)
}

func (s *Store) registrationPath(directory string) string {
	r := strings.NewReplacer("https://", "", "http://", "", "/", "_", ":", "_")
	return filepath.Join(s.dir, "account", "registration-"+r.Replace(directory)+".json")
}

// SessionKey returns the key that signs the web UI's cookies, creating it on first use.
func (s *Store) SessionKey() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	path := filepath.Join(s.dir, "session.key")
	if b, err := os.ReadFile(path); err == nil && len(b) >= 32 {
		return b, nil
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	return k, WriteFile(path, k, 0o600)
}

// ---- deployment state

// State is what certrelay remembers between cycles.
type State struct {
	Certificates map[string]*CertState              `json:"certificates"`
	Targets      map[string]map[string]*TargetState `json:"targets"` // target -> certificate
	LastCycle    time.Time                          `json:"last_cycle"`
	LastCycleOK  bool                               `json:"last_cycle_ok"`
	CycleError   string                             `json:"cycle_error,omitempty"`
}

// CertState follows renewals of one certificate.
type CertState struct {
	LastAttempt    time.Time `json:"last_attempt"`
	LastError      string    `json:"last_error,omitempty"`
	Failures       int       `json:"failures"`
	RenewAt        time.Time `json:"renew_at"`
	RenewReason    string    `json:"renew_reason,omitempty"`
	ARIStart       time.Time `json:"ari_start,omitzero"`
	ARIEnd         time.Time `json:"ari_end,omitzero"`
	ARIExplanation string    `json:"ari_explanation,omitempty"`
	ARICheckedAt   time.Time `json:"ari_checked_at,omitzero"`
	ARISerial      string    `json:"ari_serial,omitempty"`
}

// TargetState follows one certificate on one target.
type TargetState struct {
	Serial          string                    `json:"serial"`
	DeployedAt      time.Time                 `json:"deployed_at,omitzero"`
	LastAttempt     time.Time                 `json:"last_attempt,omitzero"`
	LastError       string                    `json:"last_error,omitempty"`
	Failures        int                       `json:"failures"`
	ReceiverVersion string                    `json:"receiver_version,omitempty"`
	Endpoints       map[string]*EndpointState `json:"endpoints,omitempty"`
}

// EndpointState is the last TLS check of one endpoint.
type EndpointState struct {
	Serial    string    `json:"serial,omitempty"`
	CheckedAt time.Time `json:"checked_at"`
	Error     string    `json:"error,omitempty"`
}

func (s *Store) statePath() string { return filepath.Join(s.dir, "state.json") }

// State returns a copy of the current state.
func (s *Store) State() *State {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadState()
}

func (s *Store) loadState() *State {
	st := &State{}
	if b, err := os.ReadFile(s.statePath()); err == nil {
		_ = json.Unmarshal(b, st)
	}
	if st.Certificates == nil {
		st.Certificates = map[string]*CertState{}
	}
	if st.Targets == nil {
		st.Targets = map[string]map[string]*TargetState{}
	}
	return st
}

// UpdateState changes the state and saves it.
func (s *Store) UpdateState(fn func(*State)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.loadState()
	fn(st)
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return WriteFile(s.statePath(), b, 0o600)
}

// Cert returns (creating) the state of a certificate.
func (st *State) Cert(name string) *CertState {
	cs := st.Certificates[name]
	if cs == nil {
		cs = &CertState{}
		st.Certificates[name] = cs
	}
	return cs
}

// Target returns (creating) the state of a certificate on a target.
func (st *State) Target(target, cert string) *TargetState {
	m := st.Targets[target]
	if m == nil {
		m = map[string]*TargetState{}
		st.Targets[target] = m
	}
	ts := m[cert]
	if ts == nil {
		ts = &TargetState{}
		m[cert] = ts
	}
	if ts.Endpoints == nil {
		ts.Endpoints = map[string]*EndpointState{}
	}
	return ts
}

// ---- history

// Event is one line of history.
type Event struct {
	Time        time.Time `json:"time"`
	Kind        string    `json:"kind"` // renew, deploy, verify, import, config, cycle, auth
	Certificate string    `json:"certificate,omitempty"`
	Target      string    `json:"target,omitempty"`
	OK          bool      `json:"ok"`
	Message     string    `json:"message"`
	Actor       string    `json:"actor,omitempty"`
}

const historyMax = 4 << 20

// Append adds an event to the history, rotating it past 4 MiB.
func (s *Store) Append(e Event) error {
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	path := filepath.Join(s.dir, "history.jsonl")
	if st, err := os.Stat(path); err == nil && st.Size() > historyMax {
		_ = os.Rename(path, path+".1")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(b, '\n'))
	return err
}

// Events returns up to limit events matching keep (nil: all), newest first.
func (s *Store) Events(limit int, keep func(*Event) bool) []Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	var all []Event
	for _, name := range []string{"history.jsonl.1", "history.jsonl"} {
		f, err := os.Open(filepath.Join(s.dir, name))
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			var e Event
			if json.Unmarshal(sc.Bytes(), &e) == nil && (keep == nil || keep(&e)) {
				all = append(all, e)
			}
		}
		_ = f.Close()
	}
	out := make([]Event, 0, min(limit, len(all)))
	for i := len(all) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, all[i])
	}
	return out
}

// WriteFile replaces path atomically with data and mode.
func WriteFile(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	return os.Rename(name, path)
}

// Equal reports whether two PEM documents hold the same bytes once trimmed.
func Equal(a, b []byte) bool { return bytes.Equal(bytes.TrimSpace(a), bytes.TrimSpace(b)) }
