// Package receiver is the target side of certrelay: the forced SSH command that
// installs a certificate where this host's own configuration says, then reloads
// the service that uses it.
//
// The central server only ever sends a certificate and its key. Which files are
// written, with which owner and mode, and which command reloads the service are
// decided here, by a root-owned file the server cannot change: a compromised
// server can at worst push a valid, publicly trusted certificate for the names
// this host accepts.
package receiver

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"go.yaml.in/yaml/v4"

	"gitlab.sw-servers.net/swenske/certrelay/internal/duration"
)

// DefaultConfigPath is where the receiver reads its configuration.
const DefaultConfigPath = "/etc/certrelay/receiver.yaml"

// Content kinds a file can hold.
const (
	ContentCert         = "cert"          // the leaf alone
	ContentChain        = "chain"         // the intermediates alone
	ContentFullChain    = "fullchain"     // leaf + intermediates
	ContentKey          = "key"           // the private key (PKCS#8 PEM)
	ContentFullChainKey = "fullchain+key" // leaf + intermediates + key in one file (traefik, HAProxy)
	ContentPFX          = "pfx"           // PKCS#12 (Plex, Java, Windows)
)

// Config is /etc/certrelay/receiver.yaml.
type Config struct {
	// RootsFile adds CA certificates (PEM) to the system roots: a private CA, or tests.
	RootsFile string `yaml:"roots_file"`
	// MinValidity refuses a certificate that expires sooner than this (default 7d).
	MinValidity duration.Duration `yaml:"min_validity"`
	// Certificates maps the names certrelay sends to what this host does with them.
	Certificates map[string]*CertConfig `yaml:"certificates"`
}

// CertConfig says how one certificate is installed.
type CertConfig struct {
	// RequireNames must all be in the certificate's SAN (e.g. "*.example.net").
	RequireNames []string `yaml:"require_names"`
	Files        []File   `yaml:"files"`
	// Reload is run (no shell) after a change; on failure the old files come back.
	Reload        []string          `yaml:"reload"`
	ReloadTimeout duration.Duration `yaml:"reload_timeout"`
	// Backups kept per file (default 1, 0 = none).
	Backups *int `yaml:"backups"`
}

// File is one file to write.
type File struct {
	Path    string `yaml:"path"`
	Content string `yaml:"content"`
	// Owner, Group and Mode default to the existing file's, or root:root 0600.
	Owner string `yaml:"owner"`
	Group string `yaml:"group"`
	Mode  string `yaml:"mode"`
	// PFXPasswordFile holds the PKCS#12 password (none: empty password).
	PFXPasswordFile string `yaml:"pfx_password_file"`
	// PFXEncoding is "modern" (AES-256, the OpenSSL 3 default) or "legacy" (3DES, old readers).
	PFXEncoding string `yaml:"pfx_encoding"`
}

func (c *CertConfig) backups() int {
	if c.Backups == nil {
		return 1
	}
	return *c.Backups
}

// LoadConfig reads and checks the receiver configuration. The file must not be
// writable by anyone but its owner, and that owner must be root or the user
// running the receiver: otherwise whoever can edit it decides what root writes.
func LoadConfig(path string) (*Config, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if err := checkOwnership(path, st); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if cfg.MinValidity == 0 {
		cfg.MinValidity = duration.Duration(7 * 24 * time.Hour)
	}
	return &cfg, nil
}

func checkOwnership(path string, st os.FileInfo) error {
	if st.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s is writable by group or others (%04o): refusing it", path, st.Mode().Perm())
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	euid := os.Geteuid()
	if sys.Uid != 0 && int(sys.Uid) != euid {
		return fmt.Errorf("%s belongs to uid %d, not root: refusing it", path, sys.Uid)
	}
	return nil
}

// Validate checks the configuration without touching the system.
func (c *Config) Validate() error {
	if len(c.Certificates) == 0 {
		return errors.New("no certificates configured")
	}
	for name, cc := range c.Certificates {
		if cc == nil {
			return fmt.Errorf("certificate %q: empty", name)
		}
		if len(cc.RequireNames) == 0 {
			return fmt.Errorf("certificate %q: require_names is mandatory", name)
		}
		if len(cc.Files) == 0 {
			return fmt.Errorf("certificate %q: no files", name)
		}
		seen := map[string]bool{}
		for i, f := range cc.Files {
			where := fmt.Sprintf("certificate %q file %d", name, i+1)
			if !filepath.IsAbs(f.Path) || filepath.Clean(f.Path) != f.Path {
				return fmt.Errorf("%s: path %q must be absolute and clean", where, f.Path)
			}
			if seen[f.Path] {
				return fmt.Errorf("%s: %s appears twice", where, f.Path)
			}
			seen[f.Path] = true
			switch f.Content {
			case ContentCert, ContentChain, ContentFullChain, ContentKey, ContentFullChainKey:
				if f.PFXPasswordFile != "" || f.PFXEncoding != "" {
					return fmt.Errorf("%s: pfx_* options only apply to content: pfx", where)
				}
			case ContentPFX:
				if f.PFXEncoding != "" && f.PFXEncoding != "modern" && f.PFXEncoding != "legacy" {
					return fmt.Errorf("%s: pfx_encoding must be modern or legacy", where)
				}
			default:
				return fmt.Errorf("%s: unknown content %q (cert, chain, fullchain, key, fullchain+key, pfx)", where, f.Content)
			}
			if f.Mode != "" {
				m, err := strconv.ParseUint(f.Mode, 8, 32)
				if err != nil || m > 0o777 {
					return fmt.Errorf("%s: mode %q is not an octal permission", where, f.Mode)
				}
				if holdsKey(f.Content) && m&0o007 != 0 {
					return fmt.Errorf("%s: %s holds the private key and would be readable by others (mode %s)", where, f.Path, f.Mode)
				}
			}
		}
		if len(cc.Reload) > 0 && !filepath.IsAbs(cc.Reload[0]) {
			return fmt.Errorf("certificate %q: reload command %q must be an absolute path", name, cc.Reload[0])
		}
		if cc.Backups != nil && (*cc.Backups < 0 || *cc.Backups > 10) {
			return fmt.Errorf("certificate %q: backups must be between 0 and 10", name)
		}
	}
	return nil
}

func holdsKey(content string) bool {
	return content == ContentKey || content == ContentFullChainKey || content == ContentPFX
}
