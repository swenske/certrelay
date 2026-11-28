package users

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6238's default, what authenticator apps compute
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// ---- TOTP (RFC 6238: HMAC-SHA1, 6 digits, 30-second steps)

const (
	totpPeriod = 30
	totpDigits = 6
	// totpSkew is how many steps before or after now a code may be from
	// (clocks drift, people type slowly).
	totpSkew = 1
)

// TOTPSecretSize is the secrets' size in bytes (160 bits, RFC 4226's advice).
const TOTPSecretSize = 20

// NewTOTPSecret is a random 160-bit secret.
func NewTOTPSecret() []byte {
	b := make([]byte, TOTPSecretSize)
	_, _ = rand.Read(b)
	return b
}

// TOTPStep is the time step t falls in.
func TOTPStep(t time.Time) uint64 { return uint64(t.Unix()) / totpPeriod }

// TOTPCode is the code of secret for step.
func TOTPCode(secret []byte, step uint64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], step)
	mac := hmac.New(sha1.New, secret)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%0*d", totpDigits, v%1_000_000)
}

// CheckTOTP returns the step code belongs to, if it is good now and newer
// than lastStep (a code works once).
func CheckTOTP(secret []byte, code string, now time.Time, lastStep uint64) (uint64, bool) {
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(code) != totpDigits {
		return 0, false
	}
	cur := TOTPStep(now)
	for d := -totpSkew; d <= totpSkew; d++ {
		step := uint64(int64(cur) + int64(d))
		if step <= lastStep {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(TOTPCode(secret, step)), []byte(code)) == 1 {
			return step, true
		}
	}
	return 0, false
}

// TOTPSecretText is the secret as authenticator apps take it typed in.
func TOTPSecretText(secret []byte) string {
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret)
}

// TOTPURI is the otpauth:// URI a QR code carries.
func TOTPURI(issuer, account string, secret []byte) string {
	label := url.PathEscape(issuer) + ":" + url.PathEscape(account)
	q := url.Values{}
	q.Set("secret", TOTPSecretText(secret))
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprint(totpDigits))
	q.Set("period", fmt.Sprint(totpPeriod))
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// SetTOTP gives name the authenticator app whose code for secret it typed:
// the code proves the app holds the secret. It returns the recovery codes
// when this is the account's first factor (shown once), nil otherwise.
func (s *Store) SetTOTP(name string, secret []byte, code string) ([]string, error) {
	var codes []string
	if len(secret) != TOTPSecretSize {
		return nil, errors.New("bad authenticator app secret")
	}
	err := s.Update(name, func(u *User) error {
		step, ok := CheckTOTP(secret, code, s.now(), 0)
		if !ok {
			return errors.New("this code does not match: check the phone's clock and type the code shown now")
		}
		first := !u.HasMFA()
		now := s.now().UTC()
		u.TOTP, u.TOTPAddedAt, u.TOTPLastStep = secret, &now, step
		if first || len(u.RecoveryCodes) == 0 {
			codes = newRecoveryCodes(u)
		}
		return nil
	})
	return codes, err
}

// RemoveTOTP removes name's authenticator app.
func (s *Store) RemoveTOTP(name string) error {
	return s.Update(name, func(u *User) error {
		u.TOTP, u.TOTPAddedAt, u.TOTPLastStep = nil, nil, 0
		if !u.HasMFA() {
			u.RecoveryCodes = nil
		}
		return nil
	})
}

// Second factors in a row that may be wrong before the account's second
// factor locks: 1 minute, then twice as long each time, up to an hour.
const (
	mfaFreeFailures = 5
	mfaMaxLock      = time.Hour
)

// ErrMFALocked: too many wrong second factors in a row for this account.
var ErrMFALocked = errors.New("too many wrong second factors for this account: wait a while, or use another way in")

// secondFactor runs check on name's account under the lock, after the
// account's lockout, and records the outcome in the same write: parallel
// tries are counted one by one.
func (s *Store) secondFactor(name string, check func(*User) error) error {
	var result error
	err := s.locked(true, func() (bool, error) {
		u := s.users[name]
		if u == nil {
			return false, ErrNotFound
		}
		now := s.now()
		if u.MFALockedUntil != nil && now.Before(*u.MFALockedUntil) {
			result = ErrMFALocked
			return false, nil
		}
		c := u.clone()
		if err := check(c); err != nil {
			c = u.clone() // nothing check changed stays
			c.MFAFailures++
			if c.MFAFailures > mfaFreeFailures {
				d := min(time.Minute<<min(c.MFAFailures-mfaFreeFailures-1, 6), mfaMaxLock)
				until := now.Add(d).UTC()
				c.MFALockedUntil = &until
			}
			result = err
		} else {
			c.MFAFailures, c.MFALockedUntil = 0, nil
		}
		s.users[name] = c
		return true, nil
	})
	if err != nil {
		return err
	}
	return result
}

// MFAAllowed reports whether name's second factor is locked.
func (s *Store) MFAAllowed(name string) error {
	u, ok := s.Get(name)
	if !ok {
		return ErrNotFound
	}
	if u.MFALockedUntil != nil && s.now().Before(*u.MFALockedUntil) {
		return ErrMFALocked
	}
	return nil
}

// MFAFailed counts a wrong second factor checked elsewhere (a security key).
func (s *Store) MFAFailed(name string, why error) error {
	return s.secondFactor(name, func(*User) error { return why })
}

// UseTOTP checks a code of name's authenticator app and spends it.
func (s *Store) UseTOTP(name, code string) error {
	return s.secondFactor(name, func(u *User) error {
		if u.TOTPAddedAt == nil {
			return errors.New("this account has no authenticator app")
		}
		step, ok := CheckTOTP(u.TOTP, code, s.now(), u.TOTPLastStep)
		if !ok {
			return errors.New("wrong or already used code")
		}
		u.TOTPLastStep = step
		return nil
	})
}

// ---- recovery codes: 10, each 12 Crockford base32 characters (60 bits)

const recoveryCount = 10

const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

func randomBase32(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	out := make([]byte, n)
	for i, v := range b {
		out[i] = crockford[v&31]
	}
	return string(out)
}

func groups(s string, size int) string {
	var parts []string
	for len(s) > size {
		parts = append(parts, s[:size])
		s = s[size:]
	}
	return strings.Join(append(parts, s), "-")
}

// normalizeCode reads a code the way people type it: any case, dashes and
// spaces ignored, O as 0, I and L as 1.
func normalizeCode(c string) string {
	r := strings.NewReplacer("-", "", " ", "", "O", "0", "I", "1", "L", "1")
	return r.Replace(strings.ToUpper(strings.TrimSpace(c)))
}

func hashCode(c string) string {
	sum := sha256.Sum256([]byte(normalizeCode(c)))
	return hex.EncodeToString(sum[:])
}

// newRecoveryCodes replaces u's recovery codes; it returns them in clear.
func newRecoveryCodes(u *User) []string {
	codes := make([]string, recoveryCount)
	u.RecoveryCodes = make([]string, recoveryCount)
	for i := range codes {
		codes[i] = groups(randomBase32(12), 4)
		u.RecoveryCodes[i] = hashCode(codes[i])
	}
	return codes
}

// NewRecoveryCodes replaces name's recovery codes and returns them.
func (s *Store) NewRecoveryCodes(name string) ([]string, error) {
	var codes []string
	err := s.Update(name, func(u *User) error {
		if !u.HasMFA() {
			return errors.New("set up an authenticator app or a security key first")
		}
		codes = newRecoveryCodes(u)
		return nil
	})
	return codes, err
}

// UseRecoveryCode spends one of name's recovery codes.
func (s *Store) UseRecoveryCode(name, code string) error {
	h := hashCode(code)
	return s.secondFactor(name, func(u *User) error {
		for i, c := range u.RecoveryCodes {
			if subtle.ConstantTimeCompare([]byte(c), []byte(h)) == 1 {
				u.RecoveryCodes = append(u.RecoveryCodes[:i:i], u.RecoveryCodes[i+1:]...)
				return nil
			}
		}
		return errors.New("wrong or already used recovery code")
	})
}

// ---- security keys

// AddKey stores a security key made for rpID. It returns the recovery
// codes when this is the account's first factor (shown once), nil otherwise.
func (s *Store) AddKey(name string, key SecurityKey) ([]string, error) {
	var codes []string
	err := s.Update(name, func(u *User) error {
		for _, k := range u.Keys {
			if subtle.ConstantTimeCompare(k.Credential.ID, key.Credential.ID) == 1 {
				return errors.New("this security key is already registered")
			}
		}
		first := !u.HasMFA()
		key.CreatedAt = s.now().UTC()
		u.Keys = append(u.Keys, key)
		if first || len(u.RecoveryCodes) == 0 {
			codes = newRecoveryCodes(u)
		}
		return nil
	})
	return codes, err
}

// RemoveKey removes name's security key whose credential ID is id (hex).
func (s *Store) RemoveKey(name, id string) error {
	return s.Update(name, func(u *User) error {
		for i, k := range u.Keys {
			if hex.EncodeToString(k.Credential.ID) == id {
				u.Keys = append(u.Keys[:i:i], u.Keys[i+1:]...)
				if !u.HasMFA() {
					u.RecoveryCodes = nil
				}
				return nil
			}
		}
		return errors.New("no such security key")
	})
}

// KeyUsed records a sign-in with the key whose credential ID is id, with
// the authenticator's new state (its signature counter).
func (s *Store) KeyUsed(name string, id []byte, update func(*SecurityKey)) error {
	return s.secondFactor(name, func(u *User) error {
		for i := range u.Keys {
			if subtle.ConstantTimeCompare(u.Keys[i].Credential.ID, id) == 1 {
				now := s.now().UTC()
				u.Keys[i].LastUsedAt = &now
				update(&u.Keys[i])
				return nil
			}
		}
		return errors.New("no such security key")
	})
}

// KeyID is a security key's credential ID as shown and posted (hex).
func KeyID(k SecurityKey) string { return hex.EncodeToString(k.Credential.ID) }
