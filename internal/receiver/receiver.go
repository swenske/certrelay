package receiver

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"software.sslmate.com/src/go-pkcs12"

	"gitlab.sw-servers.net/swenske/certrelay/internal/bundle"
)

// maxRequest bounds what is read from stdin: a chain and a key are a few KiB.
const maxRequest = 1 << 20

// Receiver installs certificates according to its configuration.
type Receiver struct {
	Config  *Config
	Version string
	Now     func() time.Time
	// Roots overrides the trust store (tests); nil means system roots + RootsFile.
	Roots *x509.CertPool
}

// Serve reads one request from in, acts on it and writes the response to out.
// It returns the process exit status.
func (r *Receiver) Serve(ctx context.Context, in io.Reader, out io.Writer) int {
	resp := r.handle(ctx, in)
	resp.Version = bundle.ProtocolVersion
	resp.Receiver = r.Version
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	_ = enc.Encode(resp)
	if !resp.OK {
		return 1
	}
	return 0
}

func (r *Receiver) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Receiver) handle(ctx context.Context, in io.Reader) *bundle.Response {
	data, err := io.ReadAll(io.LimitReader(in, maxRequest+1))
	if err != nil {
		return fail("read request: %v", err)
	}
	if len(data) > maxRequest {
		return fail("request larger than %d bytes", maxRequest)
	}
	var req bundle.Request
	if err := json.Unmarshal(data, &req); err != nil {
		return fail("decode request: %v", err)
	}
	if req.Version != bundle.ProtocolVersion {
		return fail("protocol version %d, this receiver speaks %d", req.Version, bundle.ProtocolVersion)
	}
	switch req.Action {
	case bundle.ActionStatus:
		return r.status(req.Certificate)
	case bundle.ActionInstall:
		return r.install(ctx, &req)
	default:
		return fail("unknown action %q", req.Action)
	}
}

func fail(format string, args ...any) *bundle.Response {
	return &bundle.Response{OK: false, Error: fmt.Sprintf(format, args...)}
}

// status reports what is on disk now, for one certificate or all of them.
func (r *Receiver) status(name string) *bundle.Response {
	names := make([]string, 0, len(r.Config.Certificates))
	for n := range r.Config.Certificates {
		if name == "" || n == name {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return fail("certificate %q is not configured on this host", name)
	}
	sort.Strings(names)
	resp := &bundle.Response{OK: true}
	for _, n := range names {
		cs := bundle.CertStatus{Name: n}
		for _, f := range r.Config.Certificates[n].Files {
			fs := bundle.FileStatus{Path: f.Path, Content: f.Content}
			if leaf, err := readInstalledLeaf(f); err != nil {
				fs.Error = err.Error()
			} else if leaf != nil {
				fs.Serial = bundle.Serial(leaf)
				fs.NotAfter = leaf.NotAfter
			}
			cs.Files = append(cs.Files, fs)
		}
		resp.Status = append(resp.Status, cs)
	}
	return resp
}

// readInstalledLeaf returns the leaf certificate a file holds (nil for key or chain files).
func readInstalledLeaf(f File) (*x509.Certificate, error) {
	switch f.Content {
	case ContentKey, ContentChain:
		_, err := os.Stat(f.Path)
		return nil, err
	}
	data, err := os.ReadFile(f.Path)
	if err != nil {
		return nil, err
	}
	if f.Content == ContentPFX {
		pw, err := pfxPassword(f)
		if err != nil {
			return nil, err
		}
		_, leaf, _, err := pkcs12.DecodeChain(data, pw)
		return leaf, err
	}
	certs, err := bundle.ParseCertificates(data)
	if err != nil {
		return nil, err
	}
	return certs[0], nil
}

// verify checks that what we were sent deserves to replace what is installed.
func (r *Receiver) verify(cc *CertConfig, p *bundle.Parsed) error {
	if missing := bundle.MissingNames(p.Leaf, cc.RequireNames); len(missing) > 0 {
		return fmt.Errorf("certificate lacks the names this host requires: %s", strings.Join(missing, ", "))
	}
	now := r.now()
	if p.Leaf.NotBefore.After(now.Add(5 * time.Minute)) {
		return fmt.Errorf("certificate is not valid before %s", p.Leaf.NotBefore.UTC().Format(time.RFC3339))
	}
	if p.Leaf.NotAfter.Sub(now) < r.Config.MinValidity.D() {
		return fmt.Errorf("certificate expires %s, sooner than the %s this host requires",
			p.Leaf.NotAfter.UTC().Format(time.RFC3339), r.Config.MinValidity)
	}
	roots := r.Roots
	if roots == nil {
		var err error
		roots, err = x509.SystemCertPool()
		if err != nil || roots == nil {
			roots = x509.NewCertPool()
		}
		if r.Config.RootsFile != "" {
			pemData, err := os.ReadFile(r.Config.RootsFile)
			if err != nil {
				return fmt.Errorf("roots_file: %w", err)
			}
			if !roots.AppendCertsFromPEM(pemData) {
				return fmt.Errorf("roots_file %s holds no certificate", r.Config.RootsFile)
			}
		}
	}
	inter := x509.NewCertPool()
	for _, c := range p.Intermediates {
		inter.AddCert(c)
	}
	_, err := p.Leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	if err != nil {
		return fmt.Errorf("certificate is not trusted: %w", err)
	}
	return nil
}

// planned is one file's change, prepared before anything is written.
type planned struct {
	f       File
	data    []byte
	uid     int
	gid     int
	mode    os.FileMode
	existed bool
	old     []byte
	oldUID  int
	oldGID  int
	oldMode os.FileMode
	changed bool
	backup  string
}

func (r *Receiver) install(ctx context.Context, req *bundle.Request) *bundle.Response {
	cc, ok := r.Config.Certificates[req.Certificate]
	if !ok {
		return fail("certificate %q is not configured on this host", req.Certificate)
	}
	p, err := bundle.Parse([]byte(req.FullChain), []byte(req.Key))
	if err != nil {
		return fail("%v", err)
	}
	if err := r.verify(cc, p); err != nil {
		return fail("%v", err)
	}

	plan := make([]*planned, 0, len(cc.Files))
	for _, f := range cc.Files {
		pl, err := prepare(f, p)
		if err != nil {
			return fail("%s: %v", f.Path, err)
		}
		plan = append(plan, pl)
	}
	resp := &bundle.Response{OK: true, Serial: bundle.Serial(p.Leaf), NotAfter: p.Leaf.NotAfter}
	changed := false
	for _, pl := range plan {
		changed = changed || pl.changed
	}
	if !changed && !req.Force {
		for _, pl := range plan {
			resp.Files = append(resp.Files, bundle.FileResult{Path: pl.f.Path})
		}
		return resp
	}

	stamp := r.now().UTC().Format("20060102T150405Z")
	var written []*planned
	for _, pl := range plan {
		if !pl.changed {
			continue
		}
		if pl.existed && cc.backups() > 0 {
			pl.backup = pl.f.Path + ".certrelay-" + stamp
			// a backup is never more open than the new file, and one holding a key
			// is for its owner only, even when the file it copies was readable by all
			buid, bgid, bmode := pl.oldUID, pl.oldGID, pl.oldMode&pl.mode
			if holdsKey(pl.f.Content) {
				buid, bgid, bmode = pl.uid, pl.gid, bmode&^0o077
			}
			if err := writeAtomic(pl.backup, pl.old, buid, bgid, bmode); err != nil {
				r.rollback(written)
				return fail("back up %s: %v", pl.f.Path, err)
			}
		}
		if err := writeAtomic(pl.f.Path, pl.data, pl.uid, pl.gid, pl.mode); err != nil {
			r.rollback(written)
			return fail("write %s: %v", pl.f.Path, err)
		}
		written = append(written, pl)
	}
	resp.Changed = len(written) > 0
	for _, pl := range plan {
		resp.Files = append(resp.Files, bundle.FileResult{Path: pl.f.Path, Changed: pl.changed, Backup: pl.backup})
	}

	if len(cc.Reload) > 0 {
		rr := runReload(ctx, cc)
		resp.Reload = rr
		if rr.ExitCode != 0 {
			r.rollback(written)
			resp.RolledBack = true
			resp.OK = false
			resp.Error = fmt.Sprintf("reload %s failed (exit %d): previous files restored", strings.Join(cc.Reload, " "), rr.ExitCode)
			if len(written) > 0 {
				again := runReload(ctx, cc)
				if again.ExitCode != 0 {
					resp.Error += fmt.Sprintf("; reload after the restore failed too (exit %d)", again.ExitCode)
				}
			}
			return resp
		}
	}
	for _, pl := range written {
		pruneBackups(pl.f.Path, cc.backups())
	}
	return resp
}

// rollback puts back the files written so far, in reverse order.
func (r *Receiver) rollback(written []*planned) {
	for i := len(written) - 1; i >= 0; i-- {
		pl := written[i]
		if pl.existed {
			_ = writeAtomic(pl.f.Path, pl.old, pl.oldUID, pl.oldGID, pl.oldMode)
		} else {
			_ = os.Remove(pl.f.Path)
		}
	}
}

// prepare computes a file's new content and ownership and whether it changes.
func prepare(f File, p *bundle.Parsed) (*planned, error) {
	pl := &planned{f: f, uid: os.Geteuid(), gid: os.Getegid(), mode: 0o600}
	if os.Geteuid() == 0 {
		pl.uid, pl.gid = 0, 0
	}
	if st, err := os.Lstat(f.Path); err == nil {
		if !st.Mode().IsRegular() {
			return nil, errors.New("exists and is not a regular file (symlinks are not followed)")
		}
		old, err := os.ReadFile(f.Path)
		if err != nil {
			return nil, err
		}
		pl.existed, pl.old = true, old
		pl.oldMode = st.Mode().Perm()
		if sys, ok := st.Sys().(*syscall.Stat_t); ok {
			pl.oldUID, pl.oldGID = int(sys.Uid), int(sys.Gid)
		}
		pl.uid, pl.gid, pl.mode = pl.oldUID, pl.oldGID, pl.oldMode
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if f.Owner != "" {
		u, err := user.Lookup(f.Owner)
		if err != nil {
			return nil, err
		}
		pl.uid, _ = strconv.Atoi(u.Uid)
	}
	if f.Group != "" {
		g, err := user.LookupGroup(f.Group)
		if err != nil {
			return nil, err
		}
		pl.gid, _ = strconv.Atoi(g.Gid)
	}
	if f.Mode != "" {
		m, _ := strconv.ParseUint(f.Mode, 8, 32)
		pl.mode = os.FileMode(m)
	}
	if holdsKey(f.Content) && pl.mode&0o007 != 0 {
		return nil, fmt.Errorf("would hold the private key with mode %04o, readable by others: set mode in receiver.yaml", pl.mode)
	}

	switch f.Content {
	case ContentCert:
		pl.data = bundle.EncodeCertificates(p.Leaf)
	case ContentChain:
		pl.data = bundle.EncodeCertificates(p.Intermediates...)
	case ContentFullChain:
		pl.data = p.FullChain()
	case ContentKey:
		pl.data = p.KeyPEM
	case ContentFullChainKey:
		pl.data = append(p.FullChain(), p.KeyPEM...)
	case ContentPFX:
		pw, err := pfxPassword(f)
		if err != nil {
			return nil, err
		}
		if pl.existed && pfxHolds(pl.old, pw, p) {
			pl.data = pl.old // PKCS#12 output is salted: compare what it holds, not its bytes
		} else {
			enc := pkcs12.Modern2023
			if f.PFXEncoding == "legacy" {
				enc = pkcs12.LegacyDES
			}
			pl.data, err = enc.Encode(p.Key, p.Leaf, p.Intermediates, pw)
			if err != nil {
				return nil, fmt.Errorf("encode PKCS#12: %w", err)
			}
		}
	}
	pl.changed = !pl.existed || !bytes.Equal(pl.old, pl.data) ||
		pl.uid != pl.oldUID || pl.gid != pl.oldGID || pl.mode != pl.oldMode
	return pl, nil
}

func pfxPassword(f File) (string, error) {
	if f.PFXPasswordFile == "" {
		return "", nil
	}
	b, err := os.ReadFile(f.PFXPasswordFile)
	if err != nil {
		return "", fmt.Errorf("pfx_password_file: %w", err)
	}
	return strings.TrimRight(string(b), "\r\n"), nil
}

func pfxHolds(data []byte, password string, p *bundle.Parsed) bool {
	key, leaf, cas, err := pkcs12.DecodeChain(data, password)
	if err != nil || leaf == nil || !bytes.Equal(leaf.Raw, p.Leaf.Raw) || len(cas) != len(p.Intermediates) {
		return false
	}
	for i := range cas {
		if !bytes.Equal(cas[i].Raw, p.Intermediates[i].Raw) {
			return false
		}
	}
	signer, ok := key.(crypto.Signer)
	return ok && bundle.KeyMatches(leaf, signer) && bundle.KeyMatches(leaf, p.Key)
}

// writeAtomic replaces path with data through a temporary file in the same
// directory, so a reader sees either the old file or the new one.
func writeAtomic(path string, data []byte, uid, gid int, mode os.FileMode) error {
	dir := filepath.Dir(path)
	var rnd [6]byte
	_, _ = rand.Read(rnd[:])
	tmp := filepath.Join(dir, "."+filepath.Base(path)+".certrelay-tmp-"+hex.EncodeToString(rnd[:]))
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	cleanup := func(err error) error {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if _, err := f.Write(data); err != nil {
		return cleanup(err)
	}
	if err := f.Chown(uid, gid); err != nil && !(errors.Is(err, os.ErrPermission) && uid == os.Geteuid()) {
		return cleanup(err)
	}
	if err := f.Chmod(mode); err != nil {
		return cleanup(err)
	}
	if err := f.Sync(); err != nil {
		return cleanup(err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// pruneBackups keeps the newest n backups of path.
func pruneBackups(path string, n int) {
	matches, _ := filepath.Glob(path + ".certrelay-2*")
	sort.Strings(matches) // timestamps sort chronologically
	for len(matches) > n {
		_ = os.Remove(matches[0])
		matches = matches[1:]
	}
}

func runReload(ctx context.Context, cc *CertConfig) *bundle.ReloadResult {
	timeout := cc.ReloadTimeout.D()
	if timeout == 0 {
		timeout = 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, cc.Reload[0], cc.Reload[1:]...)
	cmd.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
	cmd.Dir = "/"
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	start := time.Now()
	err := cmd.Run()
	rr := &bundle.ReloadResult{Command: cc.Reload, Seconds: time.Since(start).Seconds()}
	if out.Len() > 4096 {
		rr.Output = string(out.Bytes()[out.Len()-4096:])
	} else {
		rr.Output = out.String()
	}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			rr.ExitCode = ee.ExitCode()
			if rr.ExitCode < 0 {
				rr.ExitCode = 255
			}
		} else {
			rr.ExitCode = 127
			rr.Output += err.Error()
		}
		if ctx.Err() != nil {
			rr.Output += fmt.Sprintf("\n(killed after %s)", timeout)
		}
	}
	return rr
}
