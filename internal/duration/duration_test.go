package duration

import (
	"testing"
	"time"
)

func TestParseAndString(t *testing.T) {
	for in, want := range map[string]time.Duration{
		"30d": 30 * 24 * time.Hour, "1d12h": 36 * time.Hour, "90m": 90 * time.Minute, "45s": 45 * time.Second, "": 0,
	} {
		got, err := Parse(in)
		if err != nil || got.D() != want {
			t.Errorf("Parse(%q) = %v, %v; want %v", in, got.D(), err, want)
		}
	}
	for _, bad := range []string{"d", "3x", "1d2", "-"} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("Parse(%q) accepted", bad)
		}
	}
	for d, want := range map[time.Duration]string{
		60 * time.Second: "1m", 90 * time.Minute: "1h30m", 2 * time.Hour: "2h", 30 * 24 * time.Hour: "30d", 45 * time.Second: "45s",
	} {
		if got := Duration(d).String(); got != want {
			t.Errorf("String(%v) = %q, want %q", d, got, want)
		}
	}
}
