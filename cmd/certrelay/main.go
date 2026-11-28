// Command certrelay obtains certificates, pushes them to the hosts that use
// them over SSH and checks that they are served. The same binary is the
// receiver those hosts run.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"gitlab.sw-servers.net/swenske/certrelay/internal/config"
	"gitlab.sw-servers.net/swenske/certrelay/internal/engine"
	"gitlab.sw-servers.net/swenske/certrelay/internal/receiver"
	"gitlab.sw-servers.net/swenske/certrelay/internal/store"
	"gitlab.sw-servers.net/swenske/certrelay/internal/users"
	"gitlab.sw-servers.net/swenske/certrelay/internal/web"
)

var version = "dev"

const usage = `certrelay obtains certificates, pushes them over SSH and checks they are served.

Server:
  certrelay serve           [-config FILE]       web UI and scheduler
  certrelay check-config    [-config FILE]       validate the configuration
  certrelay cycle           [-config FILE]       run one check cycle now
  certrelay renew NAME      [-config FILE] [-force]
  certrelay deploy NAME     [-config FILE] [-target T] [-force]
  certrelay import NAME     [-config FILE] -fullchain FILE|- [-key FILE] [-deploy]
  certrelay status TARGET   [-config FILE]       what the target's receiver has installed
  certrelay scan HOST[:PORT]                     SSH host keys to pin, with fingerprints
  certrelay pubkey          [-config FILE]       the line for the targets' authorized_keys
  certrelay keygen -out FILE                     a new ed25519 SSH key for certrelay

Local accounts (auth.local; state_dir/users.json):
  certrelay user list       [-config FILE]
  certrelay user add NAME   [-config FILE]       prints a temporary password
  certrelay user reset NAME [-config FILE]       new temporary password, second factors removed
  certrelay user delete NAME [-config FILE]

Target:
  certrelay receive         [-config FILE]       the forced SSH command (reads a request on stdin)
  certrelay receiver-check  [-config FILE]       validate /etc/certrelay/receiver.yaml

  certrelay version
`

const defaultConfig = "/etc/certrelay/config.yaml"

func main() {
	if v := buildVersion(); v != "" {
		version = v
	}
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "serve":
		err = serve(args)
	case "check-config":
		err = checkConfig(args)
	case "cycle", "renew", "deploy", "import", "status", "pubkey":
		err = operate(cmd, args)
	case "scan":
		err = scan(args)
	case "keygen":
		err = keygen(args)
	case "user":
		err = userCmd(args)
	case "receive":
		os.Exit(receive(args))
	case "receiver-check":
		err = receiverCheck(args)
	case "version", "-version", "--version":
		fmt.Println(version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "certrelay:", err)
		os.Exit(1)
	}
}

func buildVersion() string {
	if version != "dev" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return ""
}

func logger() *slog.Logger {
	opts := &slog.HandlerOptions{Level: slog.LevelInfo}
	if os.Getenv("CERTRELAY_LOG_FORMAT") == "json" {
		return slog.New(slog.NewJSONHandler(os.Stderr, opts))
	}
	return slog.New(slog.NewTextHandler(os.Stderr, opts))
}

// flags parses -config plus extra flags, and returns the positional arguments.
func flags(name string, args []string, extra func(*flag.FlagSet)) (string, []string, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	path := fs.String("config", envOr("CERTRELAY_CONFIG", defaultConfig), "configuration file")
	if extra != nil {
		extra(fs)
	}
	// accept flags after the positional argument too (certrelay renew NAME -force)
	var pos []string
	for len(args) > 0 {
		if err := fs.Parse(args); err != nil {
			return "", nil, err
		}
		args = fs.Args()
		if len(args) > 0 {
			pos = append(pos, args[0])
			args = args[1:]
		}
	}
	return *path, pos, nil
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func open(path string) (*engine.Engine, error) {
	cfg, err := config.Load(path)
	if err != nil {
		return nil, err
	}
	st, err := store.Open(cfg.StateDir)
	if err != nil {
		return nil, err
	}
	return engine.New(path, cfg, st, logger(), version), nil
}

func checkConfig(args []string) error {
	path, _, err := flags("check-config", args, nil)
	if err != nil {
		return err
	}
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	fmt.Printf("%s is valid: %d certificate(s), %d target(s)\n", path, len(cfg.Certificates), len(cfg.Targets))
	return nil
}

func serve(args []string) error {
	path, _, err := flags("serve", args, nil)
	if err != nil {
		return err
	}
	e, err := open(path)
	if err != nil {
		return err
	}
	log := e.Log
	srv, err := web.New(e, log)
	if err != nil {
		return err
	}
	cfg := e.Config()
	hs := &http.Server{
		Addr:              cfg.Listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      90 * time.Second,
		IdleTimeout:       120 * time.Second,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelDebug),
	}
	if srv.UsesTLS() {
		hs.TLSConfig = srv.TLSConfig()
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			if err := e.ReloadConfig("SIGHUP"); err != nil {
				log.Error("reload", "err", err)
			}
		}
	}()
	go e.Run(ctx, 30*time.Second)
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = hs.Shutdown(sctx)
	}()
	scheme := "http"
	if srv.UsesTLS() {
		scheme = "https"
	}
	log.Info("certrelay started", "version", version, "listen", scheme+"://"+cfg.Listen, "certificates", len(cfg.Certificates), "targets", len(cfg.Targets))
	if srv.UsesTLS() {
		err = hs.ServeTLS(ln, "", "")
	} else {
		err = hs.Serve(ln)
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func operate(cmd string, args []string) error {
	var force, deployNow bool
	var target, fullchain, key string
	path, pos, err := flags(cmd, args, func(fs *flag.FlagSet) {
		fs.BoolVar(&force, "force", false, "renew although not due / reload although unchanged")
		fs.StringVar(&target, "target", "", "only this target")
		fs.StringVar(&fullchain, "fullchain", "", "PEM full chain to import (- for stdin)")
		fs.StringVar(&key, "key", "", "PEM private key to import (default: from the -fullchain data)")
		fs.BoolVar(&deployNow, "deploy", false, "deploy right after the import")
	})
	if err != nil {
		return err
	}
	e, err := open(path)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	actor := "cli"
	if u := os.Getenv("USER"); u != "" {
		actor += ":" + u
	}
	need := func() (string, error) {
		if len(pos) != 1 {
			return "", fmt.Errorf("%s needs one name", cmd)
		}
		return pos[0], nil
	}
	switch cmd {
	case "cycle":
		if err := e.Cycle(ctx); err != nil {
			return err
		}
		st := e.Store.State()
		if !st.LastCycleOK {
			return errors.New(st.CycleError)
		}
		fmt.Println("cycle OK")
		return nil
	case "renew":
		name, err := need()
		if err != nil {
			return err
		}
		m, err := e.Renew(ctx, name, force, actor)
		if err != nil {
			return err
		}
		fmt.Printf("%s: serial %s, valid until %s\n", name, m.Serial, m.NotAfter.Format(time.RFC3339))
		return nil
	case "deploy":
		name, err := need()
		if err != nil {
			return err
		}
		res, err := e.Deploy(ctx, name, target, force, actor)
		if err != nil {
			return err
		}
		failed := 0
		for _, r := range res {
			state := "ok"
			if !r.OK {
				state, failed = "FAILED", failed+1
			}
			fmt.Printf("%-20s %-6s %s\n", r.Target, state, r.Message)
		}
		if failed > 0 {
			return fmt.Errorf("%d target(s) failed", failed)
		}
		return nil
	case "import":
		name, err := need()
		if err != nil {
			return err
		}
		// "-fullchain -" reads stdin; without -key the key is taken from the same PEM stream
		var fc, k []byte
		if fullchain == "-" {
			fc, err = io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
		} else {
			fc, err = os.ReadFile(fullchain)
		}
		if err != nil {
			return fmt.Errorf("-fullchain: %w", err)
		}
		switch key {
		case "":
			k = fc
		case "-":
			if fullchain == "-" {
				return errors.New("stdin can feed -fullchain or -key, not both: put both in one stream and omit -key")
			}
			k, err = io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
		default:
			k, err = os.ReadFile(key)
		}
		if err != nil {
			return fmt.Errorf("-key: %w", err)
		}
		m, err := e.Import(ctx, name, fc, k, deployNow, actor)
		if err != nil {
			return err
		}
		fmt.Printf("%s: imported serial %s, valid until %s\n", name, m.Serial, m.NotAfter.Format(time.RFC3339))
		return nil
	case "status":
		name, err := need()
		if err != nil {
			return err
		}
		resp, err := e.TargetStatus(ctx, name)
		if err != nil {
			return err
		}
		out, _ := json.MarshalIndent(resp, "", "  ")
		fmt.Println(string(out))
		return nil
	case "pubkey":
		line, err := e.SSHPublicKey()
		if err != nil {
			return err
		}
		fmt.Printf("command=\"sudo -n /usr/local/bin/certrelay receive\",restrict,from=\"CERTRELAY_IP\" %s\n", line)
		return nil
	}
	return nil
}

func scan(args []string) error {
	if len(args) != 1 {
		return errors.New("scan needs HOST[:PORT]")
	}
	host, port := args[0], 22
	if h, p, err := net.SplitHostPort(args[0]); err == nil {
		host = h
		if port, err = strconv.Atoi(p); err != nil {
			return err
		}
	}
	e := &engine.Engine{}
	keys, err := e.ScanHostKeys(context.Background(), host, port)
	if err != nil {
		return err
	}
	for _, k := range keys {
		fmt.Printf("%s\n    host_key: \"%s\"\n", k.Fingerprint, k.Line)
	}
	return nil
}

func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	out := fs.String("out", "", "where to write the private key")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("keygen needs -out FILE")
	}
	if _, err := os.Stat(*out); err == nil {
		return fmt.Errorf("%s exists: not overwriting it", *out)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	block, err := ssh.MarshalPrivateKey(priv, "certrelay")
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, pem.EncodeToMemory(block), 0o600); err != nil {
		return err
	}
	signer, _ := ssh.NewSignerFromKey(priv)
	pub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))) + " certrelay"
	if err := os.WriteFile(*out+".pub", []byte(pub+"\n"), 0o644); err != nil {
		return err
	}
	fmt.Println(pub)
	return nil
}

func receive(args []string) int {
	fs := flag.NewFlagSet("receive", flag.ContinueOnError)
	path := fs.String("config", receiver.DefaultConfigPath, "receiver configuration")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg, err := receiver.LoadConfig(*path)
	if err != nil {
		// answer in the protocol so the server shows the reason
		out, _ := json.Marshal(map[string]any{"version": 1, "receiver": version, "ok": false, "error": err.Error()})
		fmt.Println(string(out))
		return 1
	}
	r := &receiver.Receiver{Config: cfg, Version: version}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer stop()
	return r.Serve(ctx, os.Stdin, os.Stdout)
}

func receiverCheck(args []string) error {
	fs := flag.NewFlagSet("receiver-check", flag.ContinueOnError)
	path := fs.String("config", receiver.DefaultConfigPath, "receiver configuration")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := receiver.LoadConfig(*path)
	if err != nil {
		return err
	}
	for name, c := range cfg.Certificates {
		fmt.Printf("%s: %d file(s), requires %s", name, len(c.Files), strings.Join(c.RequireNames, ", "))
		if len(c.Reload) > 0 {
			fmt.Printf(", reloads with %s", strings.Join(c.Reload, " "))
		}
		fmt.Println()
	}
	return nil
}

// userCmd manages local accounts: the way to make the first one, and to let
// someone in again who lost their second factors.
func userCmd(args []string) error {
	if len(args) == 0 {
		return errors.New("user needs list, add NAME, reset NAME or delete NAME")
	}
	sub := args[0]
	path, pos, err := flags("user "+sub, args[1:], nil)
	if err != nil {
		return err
	}
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	us, err := users.Open(cfg.StateDir)
	if err != nil {
		return err
	}
	st, err := store.Open(cfg.StateDir)
	if err != nil {
		return err
	}
	actor := "cli"
	if u := os.Getenv("USER"); u != "" {
		actor += ":" + u
	}
	name := ""
	if sub != "list" {
		if len(pos) != 1 {
			return fmt.Errorf("user %s needs one name", sub)
		}
		name = strings.ToLower(pos[0])
	} else if len(pos) != 0 {
		return errors.New("user list takes no name")
	}
	if !cfg.Auth.LocalEnabled() && sub != "list" {
		fmt.Fprintln(os.Stderr, "note: auth.local is not enabled in the configuration: the account cannot sign in until it is")
	}
	tell := func(pw string) {
		fmt.Printf("temporary password of %s: %s\n", name, pw)
		fmt.Println("shown only now; it is changed at the first sign-in" + map[bool]string{true: ", then a second factor is set up", false: ""}[cfg.Auth.Local != nil && cfg.Auth.Local.MFA == config.MFARequired])
	}
	switch sub {
	case "list":
		for _, u := range us.List() {
			var f []string
			if u.TOTPAddedAt != nil {
				f = append(f, "app")
			}
			if len(u.Keys) > 0 {
				f = append(f, fmt.Sprintf("%d key(s)", len(u.Keys)))
			}
			if len(f) == 0 {
				f = append(f, "no second factor")
			}
			last := "never"
			if u.LastLogin != nil {
				last = u.LastLogin.Local().Format("2006-01-02 15:04")
			}
			extra := ""
			if u.MustChange {
				extra = ", temporary password"
			}
			fmt.Printf("%-24s %s, last sign-in %s%s\n", u.Name, strings.Join(f, " + "), last, extra)
		}
	case "add":
		pw, err := us.Add(name)
		if err != nil {
			return err
		}
		_ = st.Append(store.Event{Kind: "auth", OK: true, Actor: actor, Message: fmt.Sprintf("%s created the account %s", actor, name)})
		tell(pw)
	case "reset":
		pw, err := us.Reset(name)
		if err != nil {
			return err
		}
		_ = st.Append(store.Event{Kind: "auth", OK: true, Actor: actor, Message: fmt.Sprintf("%s reset the account %s (temporary password, second factors removed)", actor, name)})
		tell(pw)
	case "delete":
		if err := us.Delete(name); err != nil {
			return err
		}
		_ = st.Append(store.Event{Kind: "auth", OK: true, Actor: actor, Message: fmt.Sprintf("%s deleted the account %s", actor, name)})
		fmt.Printf("%s deleted\n", name)
	default:
		return fmt.Errorf("unknown user command %q (list, add, reset, delete)", sub)
	}
	return nil
}
