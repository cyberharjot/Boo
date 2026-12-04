package main

import (
	"boo.local/boo/internal/boo"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"time"
)

const help = `BOO — Found you! | Independent network assessment
Usage:
  boo [scan|discover|inspect|quick|web] TARGET... [options]
  boo scope TARGET...     Review resolved addresses; no port probes
  boo authorize TARGET     Review and save one explicitly permitted public IP
  boo scopes               List saved scopes and expiry
  boo revoke TARGET        Remove saved scope
  boo history
  boo diff OLD.json NEW.json
  boo report FILE.json|latest [--format html|json|csv|xml|text] [-o FILE]
  boo doctor
  boo --version
Targets: hostnames, IPs, comma-separated addresses, private CIDRs (/24 or smaller).
Only scan systems you own or have permission to assess.
Options:
  -p, --ports SPEC       Ports: 22,80,443 or 1-1024 or all
  --profile NAME         quick (36), standard (100), thorough (1000), web (10)
  -sT                    TCP connect scan (default)
  -sU                    UDP scan (default UDP ports if UDP only)
  -sV, --identify        Safe banner and TLS/HTTP identification
  -sn                    TCP-based host discovery (same as discover)
  -sL                    List resolved scope without port probes
  -Pn                    Scan all targets (default; no discovery prefilter)
  -n                     Skip reverse DNS (default)
  --reverse-dns          Look up PTR names
  --exclude SPEC         Exclude IPs or CIDRs (comma-separated)
  --targets-file FILE    Read targets, one entry per line; # comments
  --workers N            Concurrent workers (default 32, max 128)
  --rate N               Connection attempts/sec (default 200, max 1000)
  --timeout DURATION     Per-attempt timeout (default 1s)
  --retries N            Retry ambiguous results (default 1, max 2)
  --format FORMAT        text, json, csv, xml, html (default text)
  -o, --output FILE      Write report instead of stdout
  -oN FILE / -oX FILE    Text or Boo XML output (not Nmap XML schema)
  --plan                 Preview effective assessment; no port probes
  --all                  Show non-open observations in text
  --save                 Opt in to local scan history
  --quiet                Suppress progress on stderr
  --authorized           Legacy explicit public authorization flag
  --allow-public         Legacy flag; prefer one-time boo authorize TARGET
Default: 1000 curated/low TCP ports for one local IP, 100 otherwise.
Public: one approved IP per assessment; 1024 ports, 16 workers, 50 attempts/s max.
Private: 256 hosts, 300000 observations, 128 workers, 1000 attempts/s max.
  --help                 Show this help
Examples (authorized local lab):
  boo localhost
  boo quick localhost
  boo web localhost
  boo localhost --profile web -sV
  boo localhost --plan
  boo scope localhost
  boo localhost -p 80,443 -sV --all
  boo discover 192.168.1.0/28
  boo inspect localhost --save
  boo report latest --format html -o report.html
Independent TCP/UDP connect assessment; not full Nmap feature parity.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if e := run(ctx, os.Args[1:]); e != nil {
		fmt.Fprintln(os.Stderr, "boo:", e)
		if errors.Is(e, context.Canceled) {
			os.Exit(130)
		}
		os.Exit(1)
	}
}
func run(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" || args[0] == "help" {
		fmt.Print(help)
		return nil
	}
	if args[0] == "--version" || args[0] == "version" {
		fmt.Printf("BOO %s | Found you! | %s/%s\n", boo.Version, runtime.GOOS, runtime.GOARCH)
		return nil
	}
	switch args[0] {
	case "authorize":
		return authorize(ctx, args[1:])
	case "scopes":
		if len(args) != 1 {
			return fmt.Errorf("usage: boo scopes")
		}
		a, e := boo.Approvals()
		if e != nil {
			return e
		}
		if len(a) == 0 {
			fmt.Println("No saved public scopes. Use boo authorize TARGET.")
		}
		for _, v := range a {
			state := "active"
			if !v.Expires.After(time.Now()) {
				state = "expired"
			}
			fmt.Printf("%s -> %s | %s | expires %s\n", v.Target, v.IP, state, v.Expires.Local().Format(time.RFC3339))
		}
		return nil
	case "revoke":
		if len(args) != 2 {
			return fmt.Errorf("usage: boo revoke TARGET")
		}
		if e := boo.RevokeApproval(args[1]); e != nil {
			return e
		}
		fmt.Println("Saved scope removed.")
		return nil
	case "scope":
		if len(args) == 2 && (args[1] == "--help" || args[1] == "-h") {
			fmt.Println("Usage: boo scope TARGET... (DNS resolution only; no port probes)")
			return nil
		}
		if len(args) < 2 {
			return fmt.Errorf("usage: boo scope TARGET...")
		}
		c, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		targets, e := boo.PreviewScope(c, args[1:], nil)
		if e != nil {
			return e
		}
		fmt.Println("Resolved scope (DNS only; no port probes)")
		for _, t := range targets {
			a := netip.MustParseAddr(t.IP)
			kind := "public"
			if a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() {
				kind = "local/private"
			}
			fmt.Printf("  %-40s %-14s %s\n", t.IP, kind, t.Name)
		}
		fmt.Println("DNS resolution does not establish ownership or scan permission.")
		return nil
	case "doctor":
		fmt.Printf("BOO %s\nPlatform: %s/%s\nNative TCP/UDP sockets; no Nmap required.\n", boo.Version, runtime.GOOS, runtime.GOARCH)
		path, e := os.Executable()
		if e == nil {
			fmt.Println("Executable:", path)
		}
		d, e := boo.HistoryDir()
		if e == nil {
			fmt.Println("History:", d)
		}
		ifs, e := net.Interfaces()
		if e == nil {
			for _, v := range ifs {
				if v.Flags&net.FlagUp != 0 {
					fmt.Println("Interface:", v.Name)
				}
			}
		}
		return nil
	case "history":
		if len(args) != 1 {
			return fmt.Errorf("usage: boo history")
		}
		files, e := boo.History()
		if e != nil {
			return e
		}
		if len(files) == 0 {
			fmt.Println("No saved assessments. Use --save.")
		}
		for _, v := range files {
			fmt.Println(v)
		}
		return nil
	case "diff":
		if len(args) != 3 {
			return fmt.Errorf("usage: boo diff OLD.json NEW.json")
		}
		a, e := boo.Load(args[1])
		if e != nil {
			return e
		}
		b, e := boo.Load(args[2])
		if e != nil {
			return e
		}
		if !a.Complete || !b.Complete {
			fmt.Fprintln(os.Stderr, "Warning: incomplete assessments; missing observations are not closed ports.")
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(boo.Diff(a, b))
	case "report":
		return report(args[1:])
	}
	return scan(ctx, args)
}
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var opts, pos []string
	literal := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if literal {
			pos = append(pos, a)
			continue
		}
		if a == "--" {
			literal = true
			continue
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			opts = append(opts, a)
			key, _, has := strings.Cut(strings.TrimLeft(a, "-"), "=")
			f := fs.Lookup(key)
			if f != nil && !has {
				bf, ok := f.Value.(interface{ IsBoolFlag() bool })
				if !ok || !bf.IsBoolFlag() {
					if i+1 >= len(args) || (strings.HasPrefix(args[i+1], "-") && args[i+1] != "-") {
						return nil, fmt.Errorf("missing value for %s", a)
					}
					i++
					opts = append(opts, args[i])
				}
			}
		} else {
			pos = append(pos, a)
		}
	}
	if e := fs.Parse(opts); e != nil {
		return nil, e
	}
	return pos, nil
}
func output(path string, r boo.Report, format string, all bool) error {
	if path == "" || path == "-" {
		return boo.Export(os.Stdout, r, format, all)
	}
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return fmt.Errorf("create report (will not overwrite): %w", e)
	}
	e = boo.Export(f, r, format, all)
	ce := f.Close()
	if e != nil {
		os.Remove(path)
		return e
	}
	return ce
}
func validFormat(f string) bool {
	return f == "text" || f == "json" || f == "csv" || f == "xml" || f == "html"
}
func report(args []string) error {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	format := fs.String("format", "html", "")
	var out string
	fs.StringVar(&out, "o", "", "")
	fs.StringVar(&out, "output", "", "")
	pos, e := parse(fs, args)
	if e != nil {
		return e
	}
	if len(pos) != 1 || !validFormat(*format) {
		return fmt.Errorf("usage: boo report FILE|latest --format html|json|csv|xml|text [-o FILE]")
	}
	r, e := boo.Load(pos[0])
	if e != nil {
		return e
	}
	return output(out, r, *format, true)
}
func scan(ctx context.Context, args []string) error {
	// Common compatible short forms; unsupported flags fail rather than silently changing scan mode.
	var normalized []string
	for _, a := range args {
		switch a {
		case "-p-":
			normalized = append(normalized, "-p", "all")
		case "-oN":
			normalized = append(normalized, "--format", "text", "-o")
		case "-oX":
			normalized = append(normalized, "--format", "xml", "-o")
		default:
			if strings.HasPrefix(a, "-p") && len(a) > 2 && a[2] >= '0' && a[2] <= '9' {
				normalized = append(normalized, "-p", a[2:])
			} else {
				normalized = append(normalized, a)
			}
		}
	}
	args = normalized
	mode := "scan"
	if args[0] == "scan" || args[0] == "discover" || args[0] == "inspect" || args[0] == "quick" || args[0] == "web" {
		mode = args[0]
		args = args[1:]
	}
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var ports, out string
	profile := fs.String("profile", "", "")
	plan := fs.Bool("plan", false, "")
	var identify bool
	fs.StringVar(&ports, "p", "", "")
	fs.StringVar(&ports, "ports", "", "")
	fs.StringVar(&out, "o", "", "")
	fs.StringVar(&out, "output", "", "")
	fs.BoolVar(&identify, "sV", false, "")
	fs.BoolVar(&identify, "identify", false, "")
	tcp := fs.Bool("sT", false, "")
	udp := fs.Bool("sU", false, "")
	discover := fs.Bool("sn", false, "")
	listOnly := fs.Bool("sL", false, "")
	fs.Bool("Pn", false, "")
	noDNS := fs.Bool("n", false, "")
	reverse := fs.Bool("reverse-dns", false, "")
	workers := fs.Int("workers", 32, "")
	rate := fs.Int("rate", 200, "")
	timeout := fs.Duration("timeout", time.Second, "")
	retries := fs.Int("retries", 1, "")
	format := fs.String("format", "text", "")
	all := fs.Bool("all", false, "")
	save := fs.Bool("save", false, "")
	quiet := fs.Bool("quiet", false, "")
	authorized := fs.Bool("authorized", false, "")
	public := fs.Bool("allow-public", false, "")
	exclude := fs.String("exclude", "", "")
	targetsFile := fs.String("targets-file", "", "")
	h := fs.Bool("help", false, "")
	pos, e := parse(fs, args)
	if e != nil {
		if errors.Is(e, flag.ErrHelp) {
			fmt.Print(help)
			return nil
		}
		if strings.Contains(e.Error(), "-authorize") && !strings.Contains(e.Error(), "-authorized") {
			return fmt.Errorf("unknown flag --authorize; did you mean --authorized? See boo --help")
		}
		return fmt.Errorf("%w (see boo --help)", e)
	}
	if *h {
		fmt.Print(help)
		return nil
	}
	if !validFormat(*format) {
		return fmt.Errorf("unsupported format %s", *format)
	}
	if *public != *authorized {
		return fmt.Errorf("legacy public mode requires both flags; use boo authorize TARGET once instead")
	}
	if *targetsFile != "" {
		f, e := os.Open(*targetsFile)
		if e != nil {
			return e
		}
		data, e := io.ReadAll(io.LimitReader(f, 65537))
		f.Close()
		if e != nil {
			return e
		}
		if len(data) > 65536 {
			return fmt.Errorf("target file exceeds 64 KiB")
		}
		for _, line := range strings.Split(string(data), "\n") {
			line, _, _ = strings.Cut(line, "#")
			if s := strings.TrimSpace(line); s != "" {
				pos = append(pos, s)
			}
		}
	}
	if len(pos) == 0 {
		return fmt.Errorf("provide an authorized target (see --help)")
	}
	if mode == "quick" || mode == "web" {
		if *profile != "" || ports != "" || *udp || *discover {
			return fmt.Errorf("%s shortcut selects its own TCP ports; use boo scan for custom settings", mode)
		}
		*profile = mode
		if mode == "web" {
			identify = true
		}
	}
	if mode == "inspect" {
		identify = true
	}
	if mode == "discover" {
		*discover = true
	}
	if *discover && *udp {
		return fmt.Errorf("discover uses TCP only")
	}
	if *profile != "" && *profile != "quick" && *profile != "standard" && *profile != "web" && *profile != "thorough" {
		return fmt.Errorf("unknown profile %q; choose quick, standard, thorough, or web", *profile)
	}
	if *profile != "" && ports != "" {
		return fmt.Errorf("choose either --profile or --ports, not both")
	}
	if *profile != "" && (*discover || (*udp && !*tcp)) {
		return fmt.Errorf("profiles apply to TCP assessments; use --ports for UDP or discovery")
	}
	protocols := []string{"tcp"}
	if *udp {
		if *tcp {
			protocols = append(protocols, "udp")
		} else {
			protocols = []string{"udp"}
		}
	}
	var ex []string
	if *exclude != "" {
		ex = []string{*exclude}
	}
	dnsctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	ts, e := boo.PreviewScope(dnsctx, pos, ex)
	cancel()
	if e != nil {
		return e
	}
	if *listOnly && *plan {
		return fmt.Errorf("choose either -sL or --plan")
	}
	if *listOnly {
		if out != "" || *save || *format != "text" {
			return fmt.Errorf("list mode supports text stdout only")
		}
		for _, t := range ts {
			fmt.Printf("%s %s\n", t.IP, t.Name)
		}
		return nil
	}
	if !*plan {
		var omitted []boo.Target
		ts, omitted, e = boo.SelectApproved(ts, *public && *authorized)
		if e != nil {
			return e
		}
		for _, t := range omitted {
			fmt.Fprintf(os.Stderr, "Scope: skipping unapproved DNS address %s (%s); not scanned.\n", t.IP, t.Name)
		}
	}
	publicTarget := false
	for _, t := range ts {
		if !boo.IsLocalIP(t.IP) {
			publicTarget = true
		}
	}
	if ports == "" {
		ports = "standard"
		if !publicTarget && len(ts) == 1 {
			ports = "thorough"
		}
		if *profile != "" {
			ports = *profile
		}
		if *discover {
			ports = boo.DiscoveryPorts
		} else if *udp && !*tcp {
			ports = boo.UDPPorts
		}
	}
	ps, e := boo.ParsePorts(ports)
	if e != nil {
		return e
	}
	if publicTarget {
		if *rate > 50 || *workers > 16 {
			fmt.Fprintln(os.Stderr, "Public scope: applying maximum 16 workers and 50 attempts/s (shown in plan).")
		}
		if *rate > 50 {
			*rate = 50
		}
		if *workers > 16 {
			*workers = 16
		}
		if len(ps) > 1024 {
			return fmt.Errorf("public assessment supports up to 1024 selected ports; choose a narrower port selection")
		}
	}
	c := boo.Config{Targets: ts, Ports: ps, Protocols: protocols, Workers: *workers, Rate: *rate, Timeout: *timeout, Retries: *retries, Identify: identify, ReverseDNS: *reverse && !*noDNS, Discovery: *discover}
	if *plan && publicTarget {
		// A DNS-only preview may list multiple candidates, not a runnable scan.
		sample := c
		sample.Targets = nil
		for _, t := range ts {
			if !boo.IsLocalIP(t.IP) {
				sample.Targets = []boo.Target{t}
				break
			}
		}
		if e = boo.Validate(sample); e != nil {
			return e
		}
	} else if e = boo.Validate(c); e != nil {
		return e
	}
	if *plan {
		if out != "" || *save || *format != "text" {
			return fmt.Errorf("--plan supports text stdout only and does not save history")
		}
		if publicTarget {
			fmt.Println("Public DNS candidates are not authorization; actual scan requires one approved IP. Counts below describe the preview, not an executable multi-public-IP scan.")
		}
		fmt.Printf("Assessment plan (no port probes)\nTargets: %d | Ports per target: %d | Protocol: %s\nWorkers: %d | Rate cap: %d attempts/s | Timeout: %s | Retries: %d\nExpected observations: %d\n", len(ts), len(ps), strings.Join(protocols, "+"), *workers, *rate, *timeout, *retries, len(ts)*len(ps)*len(protocols))
		for _, t := range ts {
			fmt.Printf("  %s %s\n", t.IP, t.Name)
		}
		return nil
	}
	if out != "" && out != "-" {
		if _, e = os.Stat(out); e == nil {
			return fmt.Errorf("output exists: %s", out)
		} else if !os.IsNotExist(e) {
			return e
		}
	}
	last := time.Time{}
	started := time.Now()
	if !*quiet {
		fmt.Fprintf(os.Stderr, "Boo: %d target(s) × %d port(s) | %s | %d workers | max %d attempts/s\n", len(ts), len(ps), strings.Join(protocols, "+"), *workers, *rate)
	}
	r, e := boo.Scan(ctx, c, func(done, total int) {
		if !*quiet && (done == total || time.Since(last) > time.Second) {
			elapsed := time.Since(started)
			if done >= 20 && done < total {
				eta := time.Duration(float64(elapsed) * float64(total-done) / float64(done))
				fmt.Fprintf(os.Stderr, "Boo: %d/%d (%d%%) | elapsed %s | estimated remaining %s\n", done, total, 100*done/total, elapsed.Round(time.Second), eta.Round(time.Second))
			} else {
				fmt.Fprintf(os.Stderr, "Boo: %d/%d (%d%%) | elapsed %s\n", done, total, 100*done/total, elapsed.Round(time.Millisecond))
			}
			last = time.Now()
		}
	})
	if e != nil {
		return e
	}
	if e = output(out, r, *format, *all); e != nil {
		return e
	}
	if *save {
		p, e := boo.Save(r)
		if e != nil {
			return e
		}
		if !*quiet {
			fmt.Fprintln(os.Stderr, "Saved:", p)
		}
	}
	if !r.Complete {
		return context.Canceled
	}
	return nil
}
