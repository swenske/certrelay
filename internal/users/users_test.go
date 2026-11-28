package users

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func TestMain(m *testing.M) {
	bcryptCost = bcrypt.MinCost
	os.Exit(m.Run())
}

// RFC 6238 appendix B, SHA-1 column (8 digits there; the last 6 here).
func TestTOTPVectors(t *testing.T) {
	secret := []byte("12345678901234567890")
	for unix, want8 := range map[int64]string{
		59:          "94287082",
		1111111109:  "07081804",
		1111111111:  "14050471",
		1234567890:  "89005924",
		2000000000:  "69279037",
		20000000000: "65353130",
	} {
		got := TOTPCode(secret, TOTPStep(time.Unix(unix, 0)))
		if got != want8[2:] {
			t.Errorf("t=%d: got %s, want %s", unix, got, want8[2:])
		}
	}
}

func TestCheckTOTPSkewAndReplay(t *testing.T) {
	secret := NewTOTPSecret()
	now := time.Unix(1_800_000_000, 0)
	step := TOTPStep(now)
	prev := TOTPCode(secret, step-1)
	if got, ok := CheckTOTP(secret, prev, now, 0); !ok || got != step-1 {
		t.Fatal("the previous step's code must pass")
	}
	if _, ok := CheckTOTP(secret, prev, now, step-1); ok {
		t.Fatal("a code at or before the last step used must fail (replay)")
	}
	if _, ok := CheckTOTP(secret, TOTPCode(secret, step-2), now, 0); ok {
		t.Fatal("a code two steps old must fail")
	}
	if _, ok := CheckTOTP(secret, "12345", now, 0); ok {
		t.Fatal("a short code must fail")
	}
}

func TestTOTPURI(t *testing.T) {
	u := TOTPURI("certrelay", "alice", []byte("12345678901234567890"))
	if !strings.HasPrefix(u, "otpauth://totp/certrelay:alice?") || !strings.Contains(u, "secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ") {
		t.Fatal(u)
	}
}

func newStore(t *testing.T) (*Store, string) {
	t.Helper()
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s, dir
}

func TestAccountLifecycle(t *testing.T) {
	s, dir := newStore(t)
	if err := ValidName("Alice"); err == nil {
		t.Fatal("upper case must be refused")
	}
	pw, err := s.Add("alice")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Add("alice"); !errors.Is(err, ErrExists) {
		t.Fatalf("duplicate: %v", err)
	}
	fi, _ := os.Stat(filepath.Join(dir, File))
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("users.json mode %o", fi.Mode().Perm())
	}
	u, err := s.CheckPassword("alice", pw)
	if err != nil || !u.MustChange || u.Epoch == 0 {
		t.Fatalf("temporary password: %v %+v", err, u)
	}
	first := u.Epoch
	if _, err := s.CheckPassword("alice", "wrong password here"); !errors.Is(err, ErrBadCredentials) {
		t.Fatal("wrong password accepted")
	}
	if _, err := s.CheckPassword("bob", pw); !errors.Is(err, ErrBadCredentials) {
		t.Fatal("unknown user must look like a wrong password")
	}
	if _, err := s.SetPassword("alice", "short"); err == nil {
		t.Fatal("short password accepted")
	}
	if _, err := s.SetPassword("alice", pw); err == nil {
		t.Fatal("the same password accepted")
	}
	epoch, err := s.SetPassword("alice", "correct horse battery")
	if err != nil || epoch != first+1 {
		t.Fatalf("set password: %v epoch %d", err, epoch)
	}
	if u, _ := s.CheckPassword("alice", "correct horse battery"); u == nil || u.MustChange {
		t.Fatal("new password")
	}

	// the authenticator app: first factor -> recovery codes
	secret := NewTOTPSecret()
	now := time.Now()
	codes, err := s.SetTOTP("alice", secret, TOTPCode(secret, TOTPStep(now)))
	if err != nil || len(codes) != 10 {
		t.Fatalf("set totp: %v %d codes", err, len(codes))
	}
	if err := s.UseTOTP("alice", TOTPCode(secret, TOTPStep(now))); err == nil {
		t.Fatal("the enrollment code must not work again")
	}
	if err := s.UseRecoveryCode("alice", strings.ToLower(strings.ReplaceAll(codes[3], "-", " "))); err != nil {
		t.Fatalf("recovery code as typed: %v", err)
	}
	if err := s.UseRecoveryCode("alice", codes[3]); err == nil {
		t.Fatal("a recovery code works once")
	}

	// another process (the CLI) resets the account: this store sees it
	other, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Reset("alice"); err != nil {
		t.Fatal(err)
	}
	u, _ = s.Get("alice")
	if u.HasMFA() || len(u.RecoveryCodes) != 0 || !u.MustChange || u.Epoch != first+2 {
		t.Fatalf("after reset: %+v", u)
	}
	if err := s.Delete("alice"); err != nil || s.Count() != 0 {
		t.Fatalf("delete: %v", err)
	}
}

func TestOpenRefusesReadableFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, File)
	_ = os.WriteFile(p, []byte("[]"), 0o644)
	_ = os.Chmod(p, 0o644)
	if _, err := Open(dir); err == nil || !strings.Contains(err.Error(), "readable by others") {
		t.Fatalf("want a refusal, got %v", err)
	}
}

func TestNormalizeCode(t *testing.T) {
	if normalizeCode(" abcd-eFgh-ijkl ") != "ABCDEFGH1JK1" || normalizeCode("O0o") != "000" {
		t.Fatal(normalizeCode(" abcd-eFgh-ijkl "))
	}
}

func TestSecondFactorLockout(t *testing.T) {
	s, _ := newStore(t)
	if _, err := s.Add("alice"); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_900_000_000, 0)
	s.now = func() time.Time { return now }
	secret := NewTOTPSecret()
	if _, err := s.SetTOTP("alice", secret, TOTPCode(secret, TOTPStep(now))); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < mfaFreeFailures+1; i++ {
		if err := s.UseTOTP("alice", "000000"); err == nil || errors.Is(err, ErrMFALocked) {
			t.Fatalf("wrong code %d: %v", i, err)
		}
	}
	good := TOTPCode(secret, TOTPStep(now)+1)
	if err := s.UseTOTP("alice", good); !errors.Is(err, ErrMFALocked) {
		t.Fatalf("after %d wrong codes the account must be locked, got %v", mfaFreeFailures+1, err)
	}
	if u, _ := s.Get("alice"); u.TOTPLastStep >= TOTPStep(now)+1 {
		t.Fatal("a refused try must not spend the code")
	}
	now = now.Add(61 * time.Second)
	if err := s.UseTOTP("alice", TOTPCode(secret, TOTPStep(now))); err != nil {
		t.Fatalf("after the lock: %v", err)
	}
	if u, _ := s.Get("alice"); u.MFAFailures != 0 || u.MFALockedUntil != nil {
		t.Fatalf("a good code clears the count: %+v", u)
	}
}

func TestRandomFirstEpoch(t *testing.T) {
	s, _ := newStore(t)
	_, _ = s.Add("bob")
	a, _ := s.Get("bob")
	_ = s.Delete("bob")
	_, _ = s.Add("bob")
	b, _ := s.Get("bob")
	if a.Epoch == b.Epoch {
		t.Fatalf("a re-created account starts at the same epoch %d", a.Epoch)
	}
}
