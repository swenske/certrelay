package web

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"gitlab.sw-servers.net/swenske/certrelay/internal/engine"
	"gitlab.sw-servers.net/swenske/certrelay/internal/users"
)

func TestMain(m *testing.M) {
	users.FastHashesForTests()
	os.Exit(m.Run())
}

const localAuth = `public_url: https://certrelay.example.net
auth:
  local: {enabled: true}
`

func localServer(t *testing.T, extra string) (string, *engine.Engine, *users.Store) {
	t.Helper()
	ts, e := newServer(t, localAuth+extra)
	us, err := users.Open(e.Store.Dir())
	if err != nil {
		t.Fatal(err)
	}
	return ts.URL, e, us
}

func post(t *testing.T, c *http.Client, u string, form url.Values) (*http.Response, string) {
	t.Helper()
	resp, err := c.PostForm(u, form)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

func postJSON(t *testing.T, c *http.Client, u, csrf string, v any) (*http.Response, []byte) {
	t.Helper()
	b, _ := json.Marshal(v)
	req, _ := http.NewRequest(http.MethodPost, u, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	if csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	out, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, out
}

func csrfOf(t *testing.T, body string) string {
	t.Helper()
	m := csrfRE.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no CSRF token in:\n%s", body)
	}
	return m[1]
}

func expectRedirect(t *testing.T, resp *http.Response, body, want string) {
	t.Helper()
	if resp.StatusCode/100 != 3 || resp.Header.Get("Location") != want {
		t.Fatalf("want a redirect to %s, got %d %q\n%s", want, resp.StatusCode, resp.Header.Get("Location"), body)
	}
}

var (
	tokenRE  = regexp.MustCompile(`name="token" value="([^"]+)"`)
	secretRE = regexp.MustCompile(`<code class="secret">([A-Z2-7 ]+)</code>`)
	codeRE   = regexp.MustCompile(`<li>([0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4})</li>`)
)

// enrollTOTP sets up an authenticator app from the account page; it returns
// its secret and the recovery codes shown.
func enrollTOTP(t *testing.T, c *http.Client, base, pw string) ([]byte, []string) {
	t.Helper()
	_, body := get(t, c, base+"/account")
	resp, body := post(t, c, base+"/account/totp/new", url.Values{"csrf": {csrfOf(t, body)}, "current": {pw}})
	if resp.StatusCode != 200 || !strings.Contains(body, "data:image/png;base64,") {
		t.Fatalf("totp page: %d\n%s", resp.StatusCode, body)
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ReplaceAll(secretRE.FindStringSubmatch(body)[1], " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	token := html.UnescapeString(tokenRE.FindStringSubmatch(body)[1])
	resp, body = post(t, c, base+"/account/totp", url.Values{"csrf": {csrfOf(t, body)}, "token": {token}, "code": {users.TOTPCode(secret, users.TOTPStep(time.Now()))}})
	var codes []string
	for _, m := range codeRE.FindAllStringSubmatch(body, -1) {
		codes = append(codes, m[1])
	}
	if resp.StatusCode != 200 || len(codes) != 10 {
		t.Fatalf("totp confirm: %d, %d codes\n%s", resp.StatusCode, len(codes), body)
	}
	return secret, codes
}

func TestLocalAccountFlow(t *testing.T) {
	base, e, us := localServer(t, "")
	c := client(t)

	_, body := get(t, c, base+"/login")
	if !strings.Contains(body, "No account yet") {
		t.Fatalf("an empty account list says how to start:\n%s", body)
	}
	tmp, err := us.Add("alice")
	if err != nil {
		t.Fatal(err)
	}
	resp, body := get(t, c, base+"/")
	expectRedirect(t, resp, body, "/login?next=%2F")

	if resp, body := post(t, c, base+"/login", url.Values{"user": {"alice"}, "password": {"not the password"}}); resp.StatusCode != 401 || !strings.Contains(body, "Wrong user name or password") {
		t.Fatalf("wrong password: %d\n%s", resp.StatusCode, body)
	}

	// temporary password -> stage "password": only the account page
	resp, body = post(t, c, base+"/login", url.Values{"user": {"Alice "}, "password": {tmp}, "next": {"/events"}})
	expectRedirect(t, resp, body, "/account")
	resp, body = get(t, c, base+"/")
	expectRedirect(t, resp, body, "/account")
	_, body = get(t, c, base+"/account")
	if !strings.Contains(body, "temporary one") {
		t.Fatalf("account page at the password stage:\n%s", body)
	}
	if resp, _ := post(t, c, base+"/cycle", url.Values{"csrf": {csrfOf(t, body)}}); resp.StatusCode != 403 {
		t.Fatalf("an action before the sign-in is finished: %d", resp.StatusCode)
	}
	const pw = "correct horse battery staple"
	resp, body = post(t, c, base+"/account/password", url.Values{"csrf": {csrfOf(t, body)}, "current": {tmp}, "new": {pw}, "confirm": {pw}})
	expectRedirect(t, resp, body, "/account")

	// MFA required -> stage "enroll"
	resp, body = get(t, c, base+"/")
	expectRedirect(t, resp, body, "/account")
	secret, codes := enrollTOTP(t, c, base, pw)
	if resp, body := get(t, c, base+"/"); resp.StatusCode != 200 {
		t.Fatalf("dashboard after enrollment: %d\n%s", resp.StatusCode, body)
	}

	// a second browser signs in with password + code
	c2 := client(t)
	resp, body = post(t, c2, base+"/login", url.Values{"user": {"alice"}, "password": {pw}, "next": {"/events"}})
	expectRedirect(t, resp, body, "/login/mfa")
	resp, body = get(t, c2, base+"/login/mfa")
	if resp.StatusCode != 200 || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "script-src 'self'") || !strings.Contains(body, "authenticator app") {
		t.Fatalf("mfa page: %d %q\n%s", resp.StatusCode, resp.Header.Get("Content-Security-Policy"), body)
	}
	if resp, _ := post(t, c2, base+"/login/mfa", url.Values{"code": {users.TOTPCode(secret, users.TOTPStep(time.Now()))}}); resp.StatusCode != 401 {
		t.Fatalf("the enrollment code replayed: %d", resp.StatusCode)
	}
	resp, body = post(t, c2, base+"/login/mfa", url.Values{"code": {users.TOTPCode(secret, users.TOTPStep(time.Now())+1)}})
	expectRedirect(t, resp, body, "/events")
	if resp, _ := get(t, c2, base+"/events"); resp.StatusCode != 200 {
		t.Fatalf("signed in with the app: %d", resp.StatusCode)
	}

	// a third one with a recovery code, typed loosely
	c3 := client(t)
	post(t, c3, base+"/login", url.Values{"user": {"alice"}, "password": {pw}})
	resp, body = post(t, c3, base+"/login/mfa", url.Values{"recovery": {strings.ToLower(codes[0])}})
	expectRedirect(t, resp, body, "/")
	if u, _ := us.Get("alice"); len(u.RecoveryCodes) != 9 {
		t.Fatalf("recovery codes left: %d", len(u.RecoveryCodes))
	}

	// the CLI resets alice: every session ends
	if _, err := us.Reset("alice"); err != nil {
		t.Fatal(err)
	}
	for _, cl := range []*http.Client{c, c2, c3} {
		resp, body := get(t, cl, base+"/")
		expectRedirect(t, resp, body, "/login?next=%2F")
	}

	if ev := e.Store.Events(50, nil); len(ev) == 0 {
		t.Fatal("sign-ins are not in the history")
	}
}

func TestUserManagement(t *testing.T) {
	base, _, us := localServer(t, "")
	c := signInWithApp(t, base, us, "admin")
	_, body := get(t, c, base+"/users")
	resp, body := post(t, c, base+"/users", url.Values{"csrf": {csrfOf(t, body)}, "name": {"Bob"}})
	if resp.StatusCode != 200 || !strings.Contains(body, "Temporary password of <b>bob</b>") {
		t.Fatalf("add: %d\n%s", resp.StatusCode, body)
	}
	if resp, body := post(t, c, base+"/users", url.Values{"csrf": {csrfOf(t, body)}, "name": {"bob"}}); resp.StatusCode != 400 || !strings.Contains(body, "already exists") {
		t.Fatalf("duplicate: %d", resp.StatusCode)
	}
	if resp, body := post(t, c, base+"/users/admin/delete", url.Values{"csrf": {csrfOf(t, body)}}); resp.StatusCode != 400 || !strings.Contains(body, "your own account") {
		t.Fatalf("self delete: %d", resp.StatusCode)
	}
	resp, body = post(t, c, base+"/users/bob/reset", url.Values{"csrf": {csrfOf(t, body)}})
	if resp.StatusCode != 200 || !strings.Contains(body, "Temporary password of <b>bob</b>") {
		t.Fatalf("reset: %d", resp.StatusCode)
	}
	resp, body = post(t, c, base+"/users/bob/delete", url.Values{"csrf": {csrfOf(t, body)}})
	expectRedirect(t, resp, body, "/users")
	if _, ok := us.Get("bob"); ok {
		t.Fatal("bob still there")
	}
}

// signInWithApp makes name, signs in with its temporary password, changes
// it and sets up an authenticator app: a browser at the end of the stages.
func signInWithApp(t *testing.T, base string, us *users.Store, name string) *http.Client {
	t.Helper()
	tmp, err := us.Add(name)
	if err != nil {
		t.Fatal(err)
	}
	c := client(t)
	post(t, c, base+"/login", url.Values{"user": {name}, "password": {tmp}})
	_, body := get(t, c, base+"/account")
	const pw = "correct horse battery staple"
	resp, body := post(t, c, base+"/account/password", url.Values{"csrf": {csrfOf(t, body)}, "current": {tmp}, "new": {pw}, "confirm": {pw}})
	expectRedirect(t, resp, body, "/account")
	enrollTOTP(t, c, base, pw)
	return c
}

func TestBruteForceLockout(t *testing.T) {
	base, _, us := localServer(t, "")
	if _, err := us.Add("alice"); err != nil {
		t.Fatal(err)
	}
	c := client(t)
	for i := 0; i < freeTries+1; i++ {
		if resp, _ := post(t, c, base+"/login", url.Values{"user": {"alice"}, "password": {"guess number " + string(rune('a'+i))}}); resp.StatusCode != 401 {
			t.Fatalf("try %d: %d", i, resp.StatusCode)
		}
	}
	resp, _ := post(t, c, base+"/login", url.Values{"user": {"alice"}, "password": {"one more guess"}})
	if resp.StatusCode != 429 || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("after %d failures: %d", freeTries+1, resp.StatusCode)
	}
}

func TestPendingSignInDiesAfterFiveWrongCodes(t *testing.T) {
	base, _, us := localServer(t, "")
	if _, err := us.Add("alice"); err != nil {
		t.Fatal(err)
	}
	const pw = "correct horse battery staple"
	if _, err := us.SetPassword("alice", pw); err != nil {
		t.Fatal(err)
	}
	secret := users.NewTOTPSecret()
	if _, err := us.SetTOTP("alice", secret, users.TOTPCode(secret, users.TOTPStep(time.Now()))); err != nil {
		t.Fatal(err)
	}
	c := client(t)
	post(t, c, base+"/login", url.Values{"user": {"alice"}, "password": {pw}})
	for i := 0; i < pendingTries-1; i++ {
		if resp, _ := post(t, c, base+"/login/mfa", url.Values{"code": {"000000"}}); resp.StatusCode != 401 {
			t.Fatalf("wrong code %d: %d", i, resp.StatusCode)
		}
	}
	resp, body := post(t, c, base+"/login/mfa", url.Values{"code": {"000000"}})
	expectRedirect(t, resp, body, "/login")
	resp, body = post(t, c, base+"/login/mfa", url.Values{"code": {users.TOTPCode(secret, users.TOTPStep(time.Now())+1)}})
	expectRedirect(t, resp, body, "/login")
}

// ---- a software security key, to run the real WebAuthn ceremonies

type softKey struct {
	key    *ecdsa.PrivateKey
	id     []byte
	rpID   string
	origin string
	count  uint32
}

func newSoftKey(t *testing.T) *softKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	return &softKey{key: k, id: id, rpID: "certrelay.example.net", origin: "https://certrelay.example.net"}
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (k *softKey) clientData(typ, challenge string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": k.origin, "crossOrigin": false})
	return b
}

func (k *softKey) authData(flags byte, attested []byte) []byte {
	h := sha256.Sum256([]byte(k.rpID))
	k.count++
	var cnt [4]byte
	binary.BigEndian.PutUint32(cnt[:], k.count)
	out := append(append(append(h[:], flags), cnt[:]...), attested...)
	return out
}

func (k *softKey) create(t *testing.T, opts []byte) map[string]any {
	t.Helper()
	var o struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
			RP        struct {
				ID string `json:"id"`
			} `json:"rp"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(opts, &o); err != nil || o.PublicKey.Challenge == "" {
		t.Fatalf("creation options: %v\n%s", err, opts)
	}
	if o.PublicKey.RP.ID != k.rpID {
		t.Fatalf("rp.id %q", o.PublicKey.RP.ID)
	}
	x, y := k.key.X.FillBytes(make([]byte, 32)), k.key.Y.FillBytes(make([]byte, 32))
	cose, _ := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
	var idLen [2]byte
	binary.BigEndian.PutUint16(idLen[:], uint16(len(k.id)))
	attested := append(append(append(make([]byte, 16), idLen[:]...), k.id...), cose...)
	att, _ := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": k.authData(0x45, attested)})
	return map[string]any{
		"id": b64(k.id), "rawId": b64(k.id), "type": "public-key",
		"response": map[string]any{"attestationObject": b64(att), "clientDataJSON": b64(k.clientData("webauthn.create", o.PublicKey.Challenge))},
	}
}

func (k *softKey) get(t *testing.T, opts []byte, userHandle []byte) map[string]any {
	t.Helper()
	var o struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(opts, &o); err != nil || o.PublicKey.Challenge == "" {
		t.Fatalf("request options: %v\n%s", err, opts)
	}
	cd := k.clientData("webauthn.get", o.PublicKey.Challenge)
	ad := k.authData(0x05, nil)
	sum := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), sum[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, k.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{
		"id": b64(k.id), "rawId": b64(k.id), "type": "public-key",
		"response": map[string]any{"authenticatorData": b64(ad), "clientDataJSON": b64(cd), "signature": b64(sig), "userHandle": b64(userHandle)},
	}
}

func TestSecurityKey(t *testing.T) {
	base, _, us := localServer(t, "")
	tmp, _ := us.Add("alice")
	c := client(t)
	post(t, c, base+"/login", url.Values{"user": {"alice"}, "password": {tmp}})
	_, body := get(t, c, base+"/account")
	const pw = "correct horse battery staple"
	post(t, c, base+"/account/password", url.Values{"csrf": {csrfOf(t, body)}, "current": {tmp}, "new": {pw}, "confirm": {pw}})

	// register a key at the enroll stage
	_, body = get(t, c, base+"/account")
	if !strings.Contains(body, `data-webauthn="register"`) {
		t.Fatalf("no security key form:\n%s", body)
	}
	csrf := csrfOf(t, body)
	if resp, out := postJSON(t, c, base+"/account/keys/begin", csrf, map[string]string{"name": "soft", "current": "wrong"}); resp.StatusCode != 400 || !bytes.Contains(out, []byte("current password")) {
		t.Fatalf("begin without the password: %d %s", resp.StatusCode, out)
	}
	if resp, _ := postJSON(t, c, base+"/account/keys/begin", "bad-token", map[string]string{"name": "soft", "current": pw}); resp.StatusCode != 403 {
		t.Fatalf("begin without the CSRF token: %d", resp.StatusCode)
	}
	resp, opts := postJSON(t, c, base+"/account/keys/begin", csrf, map[string]string{"name": "soft", "current": pw})
	if resp.StatusCode != 200 {
		t.Fatalf("begin: %d %s", resp.StatusCode, opts)
	}
	key := newSoftKey(t)
	resp, out := postJSON(t, c, base+"/account/keys/finish", csrf, key.create(t, opts))
	var done struct{ Next string }
	_ = json.Unmarshal(out, &done)
	if resp.StatusCode != 200 || !strings.HasPrefix(done.Next, "/account/codes/") {
		t.Fatalf("finish: %d %s", resp.StatusCode, out)
	}
	_, body = get(t, c, base+done.Next)
	if n := len(codeRE.FindAllString(body, -1)); n != 10 {
		t.Fatalf("recovery codes after the first key: %d\n%s", n, body)
	}
	if resp, body := get(t, c, base+done.Next); resp.StatusCode/100 != 3 {
		t.Fatalf("codes shown twice: %d\n%s", resp.StatusCode, body)
	}
	if resp, _ := get(t, c, base+"/"); resp.StatusCode != 200 {
		t.Fatalf("dashboard after the key: %d", resp.StatusCode)
	}

	// sign in with it from another browser
	u, _ := us.Get("alice")
	c2 := client(t)
	resp, body = post(t, c2, base+"/login", url.Values{"user": {"alice"}, "password": {pw}, "next": {"/config"}})
	expectRedirect(t, resp, body, "/login/mfa")
	_, body = get(t, c2, base+"/login/mfa")
	if !strings.Contains(body, `data-webauthn="login"`) {
		t.Fatalf("no security key button:\n%s", body)
	}
	resp, opts = postJSON(t, c2, base+"/login/mfa/key/begin", "", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("login begin: %d %s", resp.StatusCode, opts)
	}
	resp, out = postJSON(t, c2, base+"/login/mfa/key/finish", "", key.get(t, opts, u.WebAuthnID))
	if resp.StatusCode != 200 || !bytes.Contains(out, []byte(`"next":"/config"`)) {
		t.Fatalf("login finish: %d %s", resp.StatusCode, out)
	}
	if resp, _ := get(t, c2, base+"/config"); resp.StatusCode != 200 {
		t.Fatalf("signed in with the key: %d", resp.StatusCode)
	}

	// a signature by another key fails
	c3 := client(t)
	post(t, c3, base+"/login", url.Values{"user": {"alice"}, "password": {pw}})
	_, opts = postJSON(t, c3, base+"/login/mfa/key/begin", "", nil)
	impostor := newSoftKey(t)
	impostor.id = key.id
	if resp, out := postJSON(t, c3, base+"/login/mfa/key/finish", "", impostor.get(t, opts, u.WebAuthnID)); resp.StatusCode != 401 {
		t.Fatalf("a forged signature: %d %s", resp.StatusCode, out)
	}
	if u, _ := us.Get("alice"); u.Keys[0].LastUsedAt == nil || u.Keys[0].Credential.Authenticator.SignCount == 0 {
		t.Fatalf("key use not recorded: %+v", u.Keys[0])
	}

	// a copy of the key whose counter is behind: refused as a clone
	clone := *key
	clone.count = 0
	c4 := client(t)
	post(t, c4, base+"/login", url.Values{"user": {"alice"}, "password": {pw}})
	_, opts = postJSON(t, c4, base+"/login/mfa/key/begin", "", nil)
	if resp, out := postJSON(t, c4, base+"/login/mfa/key/finish", "", clone.get(t, opts, u.WebAuthnID)); resp.StatusCode != 401 || !bytes.Contains(out, []byte("cloned")) {
		t.Fatalf("a key whose counter went backwards: %d %s", resp.StatusCode, out)
	}
}

func TestParallelTriesAreCountedOneByOne(t *testing.T) {
	p := newPendingLogins()
	tok := p.start("alice", 1, "/")
	l := newLimiter()
	var mu sync.Mutex
	var allowed, passed int
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, _ := p.attempt(tok)
			free := l.begin("192.0.2.1") == 0
			mu.Lock()
			defer mu.Unlock()
			if ok {
				allowed++
			}
			if free {
				passed++
			}
		}()
	}
	wg.Wait()
	if allowed != pendingTries {
		t.Errorf("a pending sign-in let %d tries through, want %d", allowed, pendingTries)
	}
	if passed != freeTries+1 {
		t.Errorf("the limiter let %d tries through, want %d", passed, freeTries+1)
	}
}

func TestClientIPGroupsIPv6By64(t *testing.T) {
	r := &http.Request{RemoteAddr: "[2001:db8:1:2:aaaa::1]:5555"}
	r2 := &http.Request{RemoteAddr: "[2001:db8:1:2:bbbb::9]:5555"}
	if clientIP(r) != clientIP(r2) || clientIP(r) != "2001:db8:1:2::/64" {
		t.Fatalf("%s %s", clientIP(r), clientIP(r2))
	}
	if clientIP(&http.Request{RemoteAddr: "192.0.2.7:1"}) != "192.0.2.7" {
		t.Fatal("IPv4")
	}
}

// A session cookie must not pass for another signed token (here a TOTP
// set-up, which would replace the app without the password).
func TestSessionCookieIsNotATOTPToken(t *testing.T) {
	base, _, us := localServer(t, "")
	c := signInWithApp(t, base, us, "alice")
	u, _ := url.Parse(base)
	var cookie string
	for _, ck := range c.Jar.Cookies(u) {
		if ck.Name == sessionCookie {
			cookie = ck.Value
		}
	}
	_, body := get(t, c, base+"/account")
	empty := users.TOTPCode(nil, users.TOTPStep(time.Now()))
	resp, body := post(t, c, base+"/account/totp", url.Values{"csrf": {csrfOf(t, body)}, "token": {cookie}, "code": {empty}})
	if resp.StatusCode != 400 || !strings.Contains(body, "took too long") {
		t.Fatalf("a session cookie used as a TOTP token: %d\n%s", resp.StatusCode, body)
	}
}

func TestLoginOrigin(t *testing.T) {
	base, _, us := localServer(t, "")
	if _, err := us.Add("alice"); err != nil {
		t.Fatal(err)
	}
	for _, h := range []map[string]string{
		{"Origin": "null"},
		{"Origin": "null", "Sec-Fetch-Site": "cross-site"},
		{"Origin": "https://evil.example"},
		{"Sec-Fetch-Site": "same-site"},
	} {
		req, _ := http.NewRequest(http.MethodPost, base+"/login", strings.NewReader("user=alice&password=x"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for k, v := range h {
			req.Header.Set(k, v)
		}
		resp, err := client(t).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 403 {
			t.Errorf("%v: %d, want 403", h, resp.StatusCode)
		}
	}
}
