// Package users holds certrelay's local accounts: a password (bcrypt) and
// second factors (an authenticator app's TOTP secret, security keys,
// recovery codes), in one JSON file of the state directory. The server and
// the CLI both change it, under a lock; each reloads it when the other did.
package users

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"sync"
	"syscall"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"golang.org/x/crypto/bcrypt"
)

// File is the accounts' file name in the state directory.
const File = "users.json"

const (
	// MinPassword and MaxPassword bound a password, in bytes (bcrypt reads 72).
	MinPassword = 12
	MaxPassword = 72
)

// bcryptCost of new hashes (tests lower it).
var bcryptCost = 12

// Errors a sign-in can end with. ErrBadCredentials covers an unknown user as
// well as a wrong password: the caller cannot tell them apart.
var (
	ErrBadCredentials = errors.New("wrong user name or password")
	ErrNotFound       = errors.New("no such user")
	ErrExists         = errors.New("this user already exists")
)

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._@-]{0,63}$`)

// User is one local account.
type User struct {
	Name         string    `json:"name"`
	PasswordHash []byte    `json:"password_hash"`
	CreatedAt    time.Time `json:"created_at"`
	// MustChange: the password is a temporary one (made by `user add` or
	// `user reset`): the next sign-in changes it before anything else.
	MustChange bool `json:"must_change,omitempty"`
	// Epoch grows when the password changes or the account is reset: the
	// browser sessions of an older epoch end.
	Epoch     int        `json:"epoch"`
	LastLogin *time.Time `json:"last_login,omitempty"`

	// TOTP is the authenticator app's secret (RFC 6238, SHA-1, 6 digits, 30 s).
	TOTP        []byte     `json:"totp,omitempty"`
	TOTPAddedAt *time.Time `json:"totp_added_at,omitempty"`
	// TOTPLastStep is the time step of the last code accepted: a code works once.
	TOTPLastStep uint64 `json:"totp_last_step,omitempty"`

	// WebAuthnID is the account's random user handle for its security keys.
	WebAuthnID []byte        `json:"webauthn_id,omitempty"`
	Keys       []SecurityKey `json:"security_keys,omitempty"`

	// RecoveryCodes are the SHA-256 (hex) of the unused codes.
	RecoveryCodes []string `json:"recovery_codes,omitempty"`

	// MFAFailures counts the wrong second factors in a row (they need the
	// password first); past a few, the account's second factor locks for a while.
	MFAFailures    int        `json:"mfa_failures,omitempty"`
	MFALockedUntil *time.Time `json:"mfa_locked_until,omitempty"`
}

// SecurityKey is one WebAuthn credential, used as a second factor.
type SecurityKey struct {
	Name string `json:"name"`
	// RPID is the host name it was made for: it works there only.
	RPID       string              `json:"rp_id"`
	CreatedAt  time.Time           `json:"created_at"`
	LastUsedAt *time.Time          `json:"last_used_at,omitempty"`
	Credential webauthn.Credential `json:"credential"`
}

// HasMFA reports whether the account has a second factor.
func (u *User) HasMFA() bool { return u.TOTPAddedAt != nil || len(u.Keys) > 0 }

// KeysFor are the security keys made for rpID.
func (u *User) KeysFor(rpID string) []SecurityKey {
	var out []SecurityKey
	for _, k := range u.Keys {
		if k.RPID == rpID {
			out = append(out, k)
		}
	}
	return out
}

func (u *User) clone() *User {
	b, _ := json.Marshal(u)
	var c User
	_ = json.Unmarshal(b, &c)
	return &c
}

// Store is the accounts file, cached in memory.
type Store struct {
	path string
	mu   sync.Mutex
	// users as last read or written, and the file's identity then
	users map[string]*User
	stamp fileStamp
	now   func() time.Time
}

type fileStamp struct {
	mod  time.Time
	size int64
	ino  uint64
}

func stampOf(fi os.FileInfo) fileStamp {
	st := fileStamp{mod: fi.ModTime(), size: fi.Size()}
	if sys, ok := fi.Sys().(*syscall.Stat_t); ok {
		st.ino = sys.Ino
	}
	return st
}

// Open reads dir/users.json, if there is one.
func Open(dir string) (*Store, error) {
	s := &Store{path: filepath.Join(dir, File), users: map[string]*User{}, now: time.Now}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reload(true); err != nil {
		return nil, err
	}
	return s, nil
}

// reload reads the file again if it changed on disk (always with force).
func (s *Store) reload(force bool) error {
	fi, err := os.Stat(s.path)
	if errors.Is(err, os.ErrNotExist) {
		s.users, s.stamp = map[string]*User{}, fileStamp{}
		return nil
	}
	if err != nil {
		return err
	}
	if !force && stampOf(fi) == s.stamp {
		return nil
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s is readable by others (mode %o): chmod 600 it", s.path, fi.Mode().Perm())
	}
	data, err := os.ReadFile(s.path)
	if err != nil {
		return err
	}
	var list []*User
	if err := json.Unmarshal(data, &list); err != nil {
		return fmt.Errorf("%s: %w", s.path, err)
	}
	users := map[string]*User{}
	for _, u := range list {
		users[u.Name] = u
	}
	s.users, s.stamp = users, stampOf(fi)
	return nil
}

func (s *Store) save() error {
	list := make([]*User, 0, len(s.users))
	for _, u := range s.users {
		list = append(list, u)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".users-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), s.path); err != nil {
		return err
	}
	if fi, err := os.Stat(s.path); err == nil {
		s.stamp = stampOf(fi)
	}
	return nil
}

// locked runs fn with the file locked against the other process, on the
// accounts as they are on disk, and saves them when fn changed something.
func (s *Store) locked(write bool, fn func() (bool, error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if write {
		lf, err := os.OpenFile(s.path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			return err
		}
		defer lf.Close()
		if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX); err != nil {
			return err
		}
		defer func() { _ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN) }()
	}
	if err := s.reload(false); err != nil {
		return err
	}
	changed, err := fn()
	if err != nil || !changed {
		return err
	}
	return s.save()
}

// Get returns a copy of the account.
func (s *Store) Get(name string) (*User, bool) {
	var out *User
	_ = s.locked(false, func() (bool, error) {
		if u := s.users[name]; u != nil {
			out = u.clone()
		}
		return false, nil
	})
	return out, out != nil
}

// List returns copies of every account, by name.
func (s *Store) List() []*User {
	var out []*User
	_ = s.locked(false, func() (bool, error) {
		for _, u := range s.users {
			out = append(out, u.clone())
		}
		return false, nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Count is the number of accounts.
func (s *Store) Count() int { return len(s.List()) }

// Update changes one account under the lock; fn's error cancels the change.
func (s *Store) Update(name string, fn func(*User) error) error {
	return s.locked(true, func() (bool, error) {
		u := s.users[name]
		if u == nil {
			return false, ErrNotFound
		}
		c := u.clone()
		if err := fn(c); err != nil {
			return false, err
		}
		s.users[name] = c
		return true, nil
	})
}

// ValidName reports why name cannot be an account's name.
func ValidName(name string) error {
	if !nameRE.MatchString(name) {
		return errors.New("a user name is 1 to 64 lower-case letters, digits, dot, dash, underscore or @, starting with a letter or digit")
	}
	return nil
}

// CheckPasswordPolicy reports why pw cannot be name's password.
func CheckPasswordPolicy(name, pw string) error {
	switch {
	case len(pw) < MinPassword:
		return fmt.Errorf("the password needs at least %d characters", MinPassword)
	case len(pw) > MaxPassword:
		return fmt.Errorf("the password can have %d bytes at most", MaxPassword)
	case bytes.EqualFold([]byte(pw), []byte(name)):
		return errors.New("the password cannot be the user name")
	}
	return nil
}

// TemporaryPassword is a random one-time password: 16 Crockford base32
// characters (80 bits) in four groups.
func TemporaryPassword() string { return groups(randomBase32(16), 4) }

// Add creates name with a temporary password, which it returns.
func (s *Store) Add(name string) (string, error) {
	if err := ValidName(name); err != nil {
		return "", err
	}
	pw := TemporaryPassword()
	hash, err := bcrypt.GenerateFromPassword([]byte(pw), bcryptCost)
	if err != nil {
		return "", err
	}
	err = s.locked(true, func() (bool, error) {
		if s.users[name] != nil {
			return false, ErrExists
		}
		// a random first epoch: a deleted account's old cookies cannot match
		// a new account of the same name
		s.users[name] = &User{Name: name, PasswordHash: hash, CreatedAt: s.now().UTC(), MustChange: true, Epoch: randomEpoch()}
		return true, nil
	})
	if err != nil {
		return "", err
	}
	return pw, nil
}

// Reset gives name a new temporary password and removes its second factors
// and recovery codes: for a user who lost them. Its sessions end.
func (s *Store) Reset(name string) (string, error) {
	pw := TemporaryPassword()
	hash, err := bcrypt.GenerateFromPassword([]byte(pw), bcryptCost)
	if err != nil {
		return "", err
	}
	err = s.Update(name, func(u *User) error {
		u.PasswordHash, u.MustChange = hash, true
		u.TOTP, u.TOTPAddedAt, u.TOTPLastStep = nil, nil, 0
		u.Keys, u.RecoveryCodes = nil, nil
		u.MFAFailures, u.MFALockedUntil = 0, nil
		u.Epoch++
		return nil
	})
	if err != nil {
		return "", err
	}
	return pw, nil
}

func randomEpoch() int {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return int(b[0]&0x3f)<<24 | int(b[1])<<16 | int(b[2])<<8 | int(b[3]) | 1
}

// Delete removes name.
func (s *Store) Delete(name string) error {
	return s.locked(true, func() (bool, error) {
		if s.users[name] == nil {
			return false, ErrNotFound
		}
		delete(s.users, name)
		return true, nil
	})
}

// dummyHash makes refusing an unknown user cost as much as a wrong password.
var (
	dummyOnce sync.Once
	dummy     []byte
)

func dummyHash() []byte {
	dummyOnce.Do(func() { dummy, _ = bcrypt.GenerateFromPassword([]byte("certrelay-no-such-user"), bcryptCost) })
	return dummy
}

// CheckPassword returns name's account if pw is its password.
func (s *Store) CheckPassword(name, pw string) (*User, error) {
	u, ok := s.Get(name)
	if !ok || len(pw) > MaxPassword {
		_ = bcrypt.CompareHashAndPassword(dummyHash(), []byte(pw))
		return nil, ErrBadCredentials
	}
	if bcrypt.CompareHashAndPassword(u.PasswordHash, []byte(pw)) != nil {
		return nil, ErrBadCredentials
	}
	return u, nil
}

// SetPassword replaces name's password (the caller checked the old one).
// Its sessions end: the caller starts a new one at the returned epoch.
func (s *Store) SetPassword(name, pw string) (int, error) {
	if err := CheckPasswordPolicy(name, pw); err != nil {
		return 0, err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(pw), bcryptCost)
	if err != nil {
		return 0, err
	}
	var epoch int
	err = s.Update(name, func(u *User) error {
		if bcrypt.CompareHashAndPassword(u.PasswordHash, []byte(pw)) == nil {
			return errors.New("choose a password different from the current one")
		}
		u.PasswordHash, u.MustChange = hash, false
		u.Epoch++
		epoch = u.Epoch
		return nil
	})
	return epoch, err
}

// Touch records a successful sign-in.
func (s *Store) Touch(name string) {
	_ = s.Update(name, func(u *User) error {
		now := s.now().UTC()
		u.LastLogin = &now
		return nil
	})
}

// NewWebAuthnID gives name a user handle for security keys if it has none.
func (s *Store) NewWebAuthnID(name string) error {
	return s.Update(name, func(u *User) error {
		if u.WebAuthnID != nil {
			return nil
		}
		id := make([]byte, 32)
		if _, err := rand.Read(id); err != nil {
			return err
		}
		u.WebAuthnID = id
		return nil
	})
}

// WebAuthnUser is an account as go-webauthn sees it, for one RP ID.
type WebAuthnUser struct {
	U    *User
	RPID string
}

func (w WebAuthnUser) WebAuthnID() []byte          { return w.U.WebAuthnID }
func (w WebAuthnUser) WebAuthnName() string        { return w.U.Name }
func (w WebAuthnUser) WebAuthnDisplayName() string { return w.U.Name }
func (w WebAuthnUser) WebAuthnCredentials() []webauthn.Credential {
	var out []webauthn.Credential
	for _, k := range w.U.KeysFor(w.RPID) {
		out = append(out, k.Credential)
	}
	return out
}

// FastHashesForTests makes new password hashes cheap: for other packages' tests only.
func FastHashesForTests() { bcryptCost = bcrypt.MinCost }
