// Package gandi answers ACME DNS-01 challenges through the Gandi LiveDNS API
// with a personal access token.
//
// It adds and removes only its own value of the _acme-challenge TXT record:
// other clients (another ACME client renewing the same name) may hold values
// there at the same moment. certrelay first carried it because lego's own
// gandiv5 provider deleted the whole record on clean-up in v5.7.0 and v5.8.0
// (go-acme/lego#3411, fixed in v5.8.1). It keeps it: it reads and rewrites the
// record under a lock, a clean-up finding the record already gone is not an
// error, and Check tells whether the token can read a zone.
package gandi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v5/challenge/dns01"
)

// DefaultBaseURL is the LiveDNS API.
const DefaultBaseURL = "https://api.gandi.net/v5/livedns"

// Provider implements lego's challenge.Provider and challenge.ProviderTimeout.
type Provider struct {
	Token   string
	BaseURL string
	TTL     int
	HTTP    *http.Client
	// PropagationTimeout and PollingInterval bound the wait for the record to show.
	PropagationTimeout time.Duration
	PollingInterval    time.Duration
	// FindZone returns the zone holding an FQDN (default: lego's SOA lookup
	// through the configured resolvers). Tests replace it.
	FindZone func(ctx context.Context, fqdn string) (string, error)

	mu sync.Mutex // wildcard and apex share one record: serialise read-modify-write
}

// New returns a provider using token.
func New(token string, ttl int) *Provider {
	if ttl < 300 {
		ttl = 300 // the LiveDNS minimum
	}
	return &Provider{
		Token:              strings.TrimSpace(token),
		BaseURL:            DefaultBaseURL,
		TTL:                ttl,
		HTTP:               &http.Client{Timeout: 30 * time.Second},
		PropagationTimeout: 10 * time.Minute,
		PollingInterval:    10 * time.Second,
	}
}

// Timeout implements challenge.ProviderTimeout.
func (p *Provider) Timeout() (time.Duration, time.Duration) {
	return p.PropagationTimeout, p.PollingInterval
}

// Present adds the challenge value.
func (p *Provider) Present(ctx context.Context, domain, _, keyAuth string) error {
	zone, name, value, err := p.locate(ctx, domain, keyAuth)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	cur, err := p.get(ctx, zone, name)
	if err != nil {
		return err
	}
	for _, v := range cur {
		if unquote(v) == value {
			return nil
		}
	}
	return p.put(ctx, zone, name, append(cur, strconv.Quote(value)))
}

// CleanUp removes the challenge value, keeping anybody else's.
func (p *Provider) CleanUp(ctx context.Context, domain, _, keyAuth string) error {
	zone, name, value, err := p.locate(ctx, domain, keyAuth)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	cur, err := p.get(ctx, zone, name)
	if err != nil {
		return err
	}
	rest := make([]string, 0, len(cur))
	for _, v := range cur {
		if unquote(v) != value {
			rest = append(rest, v)
		}
	}
	switch {
	case len(rest) == len(cur):
		return nil
	case len(rest) == 0:
		return p.do(ctx, http.MethodDelete, zone, name, nil, nil)
	default:
		return p.put(ctx, zone, name, rest)
	}
}

func (p *Provider) locate(ctx context.Context, domain, keyAuth string) (zone, name, value string, err error) {
	info := dns01.GetChallengeInfo(ctx, domain, keyAuth)
	find := p.FindZone
	if find == nil {
		find = dns01.DefaultClient().FindZoneByFqdn
	}
	authZone, err := find(ctx, info.EffectiveFQDN)
	if err != nil {
		return "", "", "", fmt.Errorf("gandi: find the zone of %s: %w", info.EffectiveFQDN, err)
	}
	sub, err := dns01.ExtractSubDomain(info.EffectiveFQDN, authZone)
	if err != nil {
		return "", "", "", fmt.Errorf("gandi: %w", err)
	}
	return dns01.UnFqdn(authZone), sub, info.Value, nil
}

func unquote(v string) string {
	if u, err := strconv.Unquote(v); err == nil {
		return u
	}
	return strings.Trim(v, `"`)
}

type rrset struct {
	TTL    int      `json:"rrset_ttl,omitempty"`
	Values []string `json:"rrset_values"`
}

func (p *Provider) get(ctx context.Context, zone, name string) ([]string, error) {
	var r rrset
	err := p.do(ctx, http.MethodGet, zone, name, nil, &r)
	if errors.Is(err, errNotFound) {
		return nil, nil
	}
	return r.Values, err
}

func (p *Provider) put(ctx context.Context, zone, name string, values []string) error {
	return p.do(ctx, http.MethodPut, zone, name, &rrset{TTL: p.TTL, Values: values}, nil)
}

var errNotFound = errors.New("not found")

func (p *Provider) do(ctx context.Context, method, zone, name string, body any, out any) error {
	u := strings.TrimRight(p.BaseURL, "/") + "/domains/" + url.PathEscape(zone) + "/records/" + url.PathEscape(name) + "/TXT"
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+p.Token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := p.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("gandi: %s %s/%s: %w", method, name, zone, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusNotFound && method == http.MethodGet {
		return errNotFound
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		msg := strings.TrimSpace(string(data))
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return fmt.Errorf("gandi: %s %s.%s TXT: HTTP %d: %s", method, name, zone, resp.StatusCode, msg)
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("gandi: decode %s: %w", name, err)
		}
	}
	return nil
}

// Check asks the API whether the token can read the zone (used by the UI and at start).
func (p *Provider) Check(ctx context.Context, zone string) error {
	u := strings.TrimRight(p.BaseURL, "/") + "/domains/" + url.PathEscape(zone)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+p.Token)
	resp, err := p.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("gandi: the token cannot read %s (HTTP %d)", zone, resp.StatusCode)
	}
	return nil
}
