package gandi

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/go-acme/lego/v5/challenge/dns01"
)

// fakeLiveDNS keeps TXT rrsets in memory and checks the token.
type fakeLiveDNS struct {
	mu      sync.Mutex
	records map[string][]string // "zone/name" -> values
	calls   []string
}

func (f *fakeLiveDNS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, r.Method)
	if r.Header.Get("Authorization") != "Bearer pat-123" {
		http.Error(w, `{"message":"bad token"}`, http.StatusUnauthorized)
		return
	}
	// /domains/{zone}/records/{name}/TXT
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) != 5 || parts[0] != "domains" || parts[2] != "records" || parts[4] != "TXT" {
		http.NotFound(w, r)
		return
	}
	key := parts[1] + "/" + parts[3]
	switch r.Method {
	case http.MethodGet:
		v, ok := f.records[key]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"rrset_values": v, "rrset_ttl": 300})
	case http.MethodPut:
		b, _ := io.ReadAll(r.Body)
		var body rrset
		if err := json.Unmarshal(b, &body); err != nil || body.TTL < 300 {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		f.records[key] = body.Values
		w.WriteHeader(http.StatusCreated)
	case http.MethodDelete:
		delete(f.records, key)
		w.WriteHeader(http.StatusNoContent)
	}
}

func provider(t *testing.T, f *fakeLiveDNS) *Provider {
	t.Setenv("LEGO_DISABLE_CNAME_SUPPORT", "true")
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	p := New("pat-123\n", 300)
	p.BaseURL = srv.URL
	p.FindZone = func(context.Context, string) (string, error) { return "example.net.", nil }
	return p
}

func TestPresentAndCleanUpKeepOtherValues(t *testing.T) {
	f := &fakeLiveDNS{records: map[string][]string{"example.net/_acme-challenge": {`"someone-else"`}}}
	p := provider(t, f)
	ctx := context.Background()

	// the wildcard and the apex share _acme-challenge.example.net: lego presents both as example.net
	if err := p.Present(ctx, "example.net", "", "auth-apex"); err != nil {
		t.Fatal(err)
	}
	if err := p.Present(ctx, "example.net", "", "auth-wild"); err != nil {
		t.Fatal(err)
	}
	apex := dns01.GetChallengeInfo(ctx, "example.net", "auth-apex").Value
	wild := dns01.GetChallengeInfo(ctx, "example.net", "auth-wild").Value
	got := f.records["example.net/_acme-challenge"]
	want := []string{`"someone-else"`, strconv.Quote(apex), strconv.Quote(wild)}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("after Present: %v, want %v", got, want)
	}
	// presenting twice adds nothing
	if err := p.Present(ctx, "example.net", "", "auth-apex"); err != nil {
		t.Fatal(err)
	}
	if len(f.records["example.net/_acme-challenge"]) != 3 {
		t.Fatalf("duplicate value: %v", f.records)
	}

	if err := p.CleanUp(ctx, "example.net", "", "auth-apex"); err != nil {
		t.Fatal(err)
	}
	if err := p.CleanUp(ctx, "example.net", "", "auth-wild"); err != nil {
		t.Fatal(err)
	}
	if got := f.records["example.net/_acme-challenge"]; len(got) != 1 || got[0] != `"someone-else"` {
		t.Fatalf("clean-up must leave the other value: %v", got)
	}
}

func TestCleanUpDeletesWhenAlone(t *testing.T) {
	f := &fakeLiveDNS{records: map[string][]string{}}
	p := provider(t, f)
	ctx := context.Background()
	if err := p.Present(ctx, "www.example.net", "", "k"); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.records["example.net/_acme-challenge.www"]; !ok {
		t.Fatalf("record not created under the subdomain: %v", f.records)
	}
	if err := p.CleanUp(ctx, "www.example.net", "", "k"); err != nil {
		t.Fatal(err)
	}
	if len(f.records) != 0 {
		t.Fatalf("record left behind: %v", f.records)
	}
	if f.calls[len(f.calls)-1] != http.MethodDelete {
		t.Fatalf("last call %s, want DELETE", f.calls[len(f.calls)-1])
	}
}

func TestBadToken(t *testing.T) {
	f := &fakeLiveDNS{records: map[string][]string{}}
	p := provider(t, f)
	p.Token = "wrong"
	err := p.Present(context.Background(), "example.net", "", "k")
	if err == nil || !strings.Contains(err.Error(), "HTTP 401") {
		t.Fatalf("want HTTP 401, got %v", err)
	}
}
