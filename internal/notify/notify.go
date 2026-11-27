// Package notify tells people about failures (ntfy) and machines that we are
// alive (an Uptime Kuma push monitor).
package notify

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// Notifier sends messages; a nil or empty one does nothing.
type Notifier struct {
	NtfyURL       string
	NtfyTopic     string
	NtfyTokenFile string
	Successes     bool
	KumaURLFile   string
	HTTP          *http.Client
	Log           *slog.Logger
}

func (n *Notifier) client() *http.Client {
	if n.HTTP != nil {
		return n.HTTP
	}
	return &http.Client{Timeout: 15 * time.Second}
}

func readSecret(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// Failure announces something that needs a human.
func (n *Notifier) Failure(ctx context.Context, title, message string) {
	n.ntfy(ctx, title, message, "high", "warning")
}

// Success announces a renewal or a deployment (when enabled).
func (n *Notifier) Success(ctx context.Context, title, message string) {
	if n != nil && n.Successes {
		n.ntfy(ctx, title, message, "default", "white_check_mark")
	}
}

func (n *Notifier) ntfy(ctx context.Context, title, message, priority, tags string) {
	if n == nil || n.NtfyURL == "" || n.NtfyTopic == "" {
		return
	}
	u := strings.TrimRight(n.NtfyURL, "/") + "/" + url.PathEscape(n.NtfyTopic)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, strings.NewReader(message))
	if err != nil {
		return
	}
	req.Header.Set("Title", "certrelay: "+title)
	req.Header.Set("Priority", priority)
	req.Header.Set("Tags", tags)
	if n.NtfyTokenFile != "" {
		tok, err := readSecret(n.NtfyTokenFile)
		if err != nil {
			n.logf("ntfy token: %v", err)
			return
		}
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := n.client().Do(req)
	if err != nil {
		n.logf("ntfy: %v", err)
		return
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		n.logf("ntfy: HTTP %d", resp.StatusCode)
	}
}

// Heartbeat reports the state of the last cycle to the Kuma push monitor.
func (n *Notifier) Heartbeat(ctx context.Context, ok bool, msg string) {
	if n == nil || n.KumaURLFile == "" {
		return
	}
	raw, err := readSecret(n.KumaURLFile)
	if err != nil {
		n.logf("kuma push URL: %v", err)
		return
	}
	u, err := url.Parse(raw)
	if err != nil {
		n.logf("kuma push URL: %v", err)
		return
	}
	q := u.Query()
	if ok {
		q.Set("status", "up")
	} else {
		q.Set("status", "down")
	}
	if len(msg) > 200 {
		msg = msg[:200]
	}
	q.Set("msg", msg)
	q.Set("ping", "")
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return
	}
	resp, err := n.client().Do(req)
	if err != nil {
		n.logf("kuma push: %v", err)
		return
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
}

func (n *Notifier) logf(format string, args ...any) {
	if n.Log != nil {
		n.Log.Warn(fmt.Sprintf(format, args...))
	}
}
