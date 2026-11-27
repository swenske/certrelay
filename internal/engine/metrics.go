package engine

import (
	"fmt"
	"io"
	"sort"
	"strings"
)

// WriteMetrics writes the Prometheus text exposition (no client library needed
// for a handful of gauges).
func (e *Engine) WriteMetrics(w io.Writer) {
	cfg := e.Config()
	st := e.Store.State()
	esc := func(s string) string {
		return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s)
	}
	gauge := func(name, help string) {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s gauge\n", name, help, name)
	}

	gauge("certrelay_build_info", "certrelay version.")
	fmt.Fprintf(w, "certrelay_build_info{version=\"%s\"} 1\n", esc(e.Version))

	gauge("certrelay_certificate_not_after_seconds", "Expiry of the current certificate (Unix time).")
	for _, crt := range cfg.Certificates {
		if c, err := e.Store.Cert(crt.Name); err == nil && c != nil {
			fmt.Fprintf(w, "certrelay_certificate_not_after_seconds{certificate=\"%s\",serial=\"%s\"} %d\n", esc(crt.Name), c.Meta.Serial, c.Meta.NotAfter.Unix())
		}
	}
	gauge("certrelay_certificate_renew_at_seconds", "When the certificate is due for renewal (Unix time).")
	gauge("certrelay_certificate_renewal_failures", "Consecutive failed renewals.")
	for _, crt := range cfg.Certificates {
		c, _ := e.Store.Cert(crt.Name)
		p := e.PlanRenewal(crt, c, st.Certificates[crt.Name])
		fmt.Fprintf(w, "certrelay_certificate_renew_at_seconds{certificate=\"%s\"} %d\n", esc(crt.Name), p.At.Unix())
		f := 0
		if cs := st.Certificates[crt.Name]; cs != nil {
			f = cs.Failures
		}
		fmt.Fprintf(w, "certrelay_certificate_renewal_failures{certificate=\"%s\"} %d\n", esc(crt.Name), f)
	}

	gauge("certrelay_target_up_to_date", "1 when the target has the current certificate installed.")
	gauge("certrelay_target_deploy_failures", "Consecutive failed deployments to the target.")
	gauge("certrelay_endpoint_serves_current", "1 when the endpoint served the current certificate at the last check.")
	for _, crt := range cfg.Certificates {
		c, _ := e.Store.Cert(crt.Name)
		for _, tn := range crt.Targets {
			ts := st.Targets[tn][crt.Name]
			up, fails := 0, 0
			if ts != nil {
				if c != nil && ts.Serial == c.Meta.Serial {
					up = 1
				}
				fails = ts.Failures
			}
			lbl := fmt.Sprintf("certificate=\"%s\",target=\"%s\"", esc(crt.Name), esc(tn))
			fmt.Fprintf(w, "certrelay_target_up_to_date{%s} %d\n", lbl, up)
			fmt.Fprintf(w, "certrelay_target_deploy_failures{%s} %d\n", lbl, fails)
			if ts == nil {
				continue
			}
			keys := make([]string, 0, len(ts.Endpoints))
			for k := range ts.Endpoints {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				es := ts.Endpoints[k]
				v := 0
				if c != nil && es.Error == "" && es.Serial == c.Meta.Serial {
					v = 1
				}
				addr, sni, _ := strings.Cut(k, "|")
				fmt.Fprintf(w, "certrelay_endpoint_serves_current{%s,endpoint=\"%s\",server_name=\"%s\"} %d\n", lbl, esc(addr), esc(sni), v)
			}
		}
	}

	gauge("certrelay_dns_token_expiry_seconds", "When the DNS provider token expires (Unix time), when configured.")
	names := make([]string, 0, len(cfg.DNSProviders))
	for n := range cfg.DNSProviders {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if exp := cfg.DNSProviders[n].TokenExpiry(); !exp.IsZero() {
			fmt.Fprintf(w, "certrelay_dns_token_expiry_seconds{provider=\"%s\"} %d\n", esc(n), exp.Unix())
		}
	}

	gauge("certrelay_last_cycle_seconds", "When the last check cycle ended (Unix time).")
	gauge("certrelay_last_cycle_ok", "1 when the last check cycle found nothing wrong.")
	if !st.LastCycle.IsZero() {
		fmt.Fprintf(w, "certrelay_last_cycle_seconds %d\n", st.LastCycle.Unix())
		ok := 0
		if st.LastCycleOK {
			ok = 1
		}
		fmt.Fprintf(w, "certrelay_last_cycle_ok %d\n", ok)
	}
}
