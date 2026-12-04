package boo

import (
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"html/template"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

func Text(w io.Writer, r Report, all bool) error {
	var b strings.Builder
	fmt.Fprintf(&b, "BOO %s | Found you!\n", clean(r.Version))
	fmt.Fprintf(&b, "Assessment %s | %d/%d observations | %s\n", clean(r.ID), r.Observed, r.Expected, r.Finished.Sub(r.Started).Round(time.Millisecond))
	if len(r.Config.Ports) > 0 {
		fmt.Fprintf(&b, "Coverage: %d target(s), %d selected ports per target | %s\n", len(r.Hosts), len(r.Config.Ports), clean(strings.Join(r.Config.Protocols, "+")))
	}
	if !r.Complete {
		fmt.Fprintln(&b, "WARNING: incomplete assessment; missing observations are not closed ports.")
	}
	totals := map[string]int{}
	responsive := 0
	for _, h := range r.Hosts {
		counts := map[string]int{}
		var minRTT float64
		hasRTT := false
		for _, p := range h.Results {
			counts[p.State]++
			totals[p.State]++
			if (p.State == "open" || p.State == "closed") && p.LatencyMS > 0 && (!hasRTT || p.LatencyMS < minRTT) {
				minRTT = p.LatencyMS
				hasRTT = true
			}
		}
		if h.State == "responsive" {
			responsive++
		}
		fmt.Fprintf(&b, "\n%s", clean(h.IP))
		if h.Name != "" {
			fmt.Fprintf(&b, " (%s)", clean(h.Name))
		}
		fmt.Fprintf(&b, " [%s]\n", clean(h.State))
		if len(h.ReverseNames) > 0 {
			fmt.Fprintf(&b, "  PTR: %s\n", clean(strings.Join(h.ReverseNames, ", ")))
		}
		fmt.Fprintf(&b, "  Ports: %s\n", stateSummary(counts))
		if hasRTT {
			fmt.Fprintf(&b, "  Fastest observed response: %.2f ms (not ICMP RTT)\n", minRTT)
		}
		if !all && counts["open"] == 0 {
			fmt.Fprintln(&b, "  No open ports detected in the selected coverage. Use --all for evidence.")
			continue
		}
		fmt.Fprintln(&b, "  PORT       STATE          SERVICE          EVIDENCE / REASON")
		for _, p := range h.Results {
			if !all && p.State != "open" {
				continue
			}
			name := PortHint(p.Port)
			evidence := p.Reason + "; port hint only"
			if p.Protocol == "udp" {
				name = "unknown"
				evidence = p.Reason
				if p.Port == 53 {
					name = "dns"
					evidence += "; port hint only"
				}
			}
			if p.Service != nil {
				name = p.Service.Name
				evidence = p.Reason + "; " + p.Service.Evidence
				if p.Service.Product != "" {
					evidence += "; " + p.Service.Product
				}
			}
			fmt.Fprintf(&b, "  %-10s %-14s %-16s %s\n", fmt.Sprintf("%d/%s", p.Port, clean(p.Protocol)), clean(p.State), clean(name), clean(evidence))
			for _, f := range p.Findings {
				fmt.Fprintf(&b, "    [%s] %s\n", clean(f.Severity), clean(f.Message))
			}
		}
		if !all && len(h.Results) > counts["open"] {
			fmt.Fprintln(&b, "  Non-open details hidden; use --all.")
		}
	}
	fmt.Fprintf(&b, "\nSummary: %d/%d responsive hosts | %s\n", responsive, len(r.Hosts), stateSummary(totals))
	if totals["filtered"]+totals["open|filtered"]+totals["unknown"] > 0 {
		fmt.Fprintln(&b, "Note: timeouts and ambiguous results do not establish that a port is closed.")
	}
	_, e := io.WriteString(w, b.String())
	return e
}
func stateSummary(counts map[string]int) string {
	keys := []string{"open", "closed", "filtered", "open|filtered", "unreachable", "unknown"}
	var parts []string
	for _, k := range keys {
		if counts[k] > 0 || k == "open" {
			parts = append(parts, fmt.Sprintf("%d %s", counts[k], k))
		}
	}
	return strings.Join(parts, ", ")
}
func Export(w io.Writer, r Report, format string, all bool) error {
	switch format {
	case "text":
		return Text(w, r, all)
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(r)
	case "csv":
		c := csv.NewWriter(w)
		if e := c.Write([]string{"ip", "port", "protocol", "state", "confidence", "reason", "service", "evidence", "latency_ms", "attempts", "observed_at"}); e != nil {
			return e
		}
		for _, h := range r.Hosts {
			for _, p := range h.Results {
				s, ev := "", ""
				if p.Service != nil {
					s = p.Service.Name
					ev = p.Service.Evidence
				}
				row := []string{h.IP, strconv.Itoa(p.Port), p.Protocol, p.State, p.Confidence, p.Reason, s, ev, fmt.Sprintf("%.3f", p.LatencyMS), strconv.Itoa(p.Attempts), p.ObservedAt.Format(time.RFC3339Nano)}
				for i, v := range row {
					trim := strings.TrimLeft(v, " \t\r\n")
					if trim != "" && strings.ContainsRune("=+-@", rune(trim[0])) {
						row[i] = "'" + v
					}
				}
				if e := c.Write(row); e != nil {
					return e
				}
			}
		}
		c.Flush()
		return c.Error()
	case "xml":
		type entry struct {
			IP         string `xml:"ip,attr"`
			Port       int    `xml:"port,attr"`
			Protocol   string `xml:"protocol,attr"`
			State      string `xml:"state"`
			Reason     string `xml:"reason"`
			Confidence string `xml:"confidence"`
			Service    string `xml:"service,omitempty"`
			Evidence   string `xml:"evidence,omitempty"`
		}
		type doc struct {
			XMLName  xml.Name `xml:"boo"`
			ID       string   `xml:"id,attr"`
			Complete bool     `xml:"complete,attr"`
			Expected int      `xml:"expected"`
			Observed int      `xml:"observed"`
			Entries  []entry  `xml:"observation"`
		}
		d := doc{ID: r.ID, Complete: r.Complete, Expected: r.Expected, Observed: r.Observed}
		for _, h := range r.Hosts {
			for _, p := range h.Results {
				e := entry{IP: h.IP, Port: p.Port, Protocol: p.Protocol, State: p.State, Reason: p.Reason, Confidence: p.Confidence}
				if p.Service != nil {
					e.Service = p.Service.Name
					e.Evidence = p.Service.Evidence
				}
				d.Entries = append(d.Entries, e)
			}
		}
		enc := xml.NewEncoder(w)
		enc.Indent("", "  ")
		return enc.Encode(d)
	case "html":
		return htmlReport.Execute(w, r)
	default:
		return fmt.Errorf("unknown format %q", format)
	}
}

var htmlReport = template.Must(template.New("report").Parse(`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Boo assessment</title><style>body{font:15px system-ui;background:#090b14;color:#e9e4ff;margin:0 auto;max-width:1100px;padding:32px}h1,h2{color:#c4b5fd}table{width:100%;border-collapse:collapse;table-layout:auto}td,th{padding:10px;border-bottom:1px solid #30283f;text-align:left;overflow-wrap:anywhere}th{background:#171426}small{color:#b9b4cb}.open{color:#91e6ac}details{margin:20px 0}summary{cursor:pointer} .warn{color:#ffd18a}@media print{body{background:white;color:black}h1,h2{color:#443077}th{background:#eee;color:black}}</style><h1>BOO — Found you!</h1><p><label for="q">Filter observations:</label> <input id="q" type="search" placeholder="IP, port, state, service" autocomplete="off"> <label><input id="open" type="checkbox"> Open only</label> <span id="shown" aria-live="polite"></span></p><p>Network assessment <code>{{.ID}}</code></p><p>{{.Started}} — {{.Finished}}</p><p>{{.Observed}} / {{.Expected}} observations. {{if not .Complete}}<strong class="warn">Incomplete assessment</strong>{{else}}Complete assessment{{end}}</p><p><small>Port hints are not confirmed services. Timeouts are ambiguous. Findings are observational, not proof of exploitability.</small></p>{{range .Hosts}}<details open><summary><strong>{{.IP}} {{.Name}}</strong> — {{.State}} ({{len .Results}} observations)</summary><table><thead><tr><th>Port</th><th>State</th><th>Confidence / reason</th><th>Service / evidence</th><th>Findings</th></tr></thead><tbody>{{range .Results}}<tr><td>{{.Port}}/{{.Protocol}}</td><td class="{{.State}}">{{.State}}</td><td>{{.Confidence}}<br><small>{{.Reason}}</small></td><td>{{with .Service}}{{.Name}} — {{.Evidence}}<br>{{.Product}}<br>{{.Banner}}{{with .TLS}}<br>TLS: {{.TLSVersion}}<br>Expires: {{.NotAfter}}<br>Verified: {{.Verified}}{{end}}{{end}}</td><td>{{range .Findings}}<p>{{.Severity}}: {{.Message}}<br><small>{{.Advice}}</small></p>{{end}}</td></tr>{{end}}</tbody></table></details>{{end}}<script>const q=document.getElementById('q'),o=document.getElementById('open'),n=document.getElementById('shown');function filter(){let count=0;for(const d of document.querySelectorAll('details')){const host=d.querySelector('summary').textContent.toLowerCase();let visible=0;for(const r of d.querySelectorAll('tbody tr')){const match=(host+' '+r.textContent.toLowerCase()).includes(q.value.toLowerCase())&&(!o.checked||r.cells[1].textContent.trim()==='open');r.hidden=!match;if(match){visible++;count++;}}d.hidden=!visible&&!!(q.value||o.checked);}n.textContent=count+' visible';}q.addEventListener('input',filter);o.addEventListener('change',filter);filter();</script></html>`))

func HistoryDir() (string, error) {
	if v := os.Getenv("BOO_HOME"); v != "" {
		return filepath.Join(v, "history"), nil
	}
	d, e := os.UserConfigDir()
	if e != nil {
		return "", e
	}
	return filepath.Join(d, "boo", "history"), nil
}
func Save(r Report) (string, error) {
	d, e := HistoryDir()
	if e != nil {
		return "", e
	}
	if e = os.MkdirAll(d, 0700); e != nil {
		return "", e
	}
	p := filepath.Join(d, r.Started.UTC().Format("20060102T150405")+"-"+r.ID+".json")
	f, e := os.CreateTemp(d, ".tmp-")
	if e != nil {
		return "", e
	}
	defer os.Remove(f.Name())
	if e = Export(f, r, "json", true); e != nil {
		f.Close()
		return "", e
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return "", e
	}
	if e = f.Close(); e != nil {
		return "", e
	}
	return p, os.Rename(f.Name(), p)
}
func History() ([]string, error) {
	d, e := HistoryDir()
	if e != nil {
		return nil, e
	}
	entries, e := os.ReadDir(d)
	if os.IsNotExist(e) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	var out []string
	for _, f := range entries {
		if !f.IsDir() && strings.HasSuffix(f.Name(), ".json") {
			out = append(out, filepath.Join(d, f.Name()))
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(out)))
	return out, nil
}
func Load(p string) (Report, error) {
	var r Report
	if p == "latest" {
		files, e := History()
		if e != nil {
			return r, e
		}
		if len(files) == 0 {
			return r, fmt.Errorf("no saved assessments")
		}
		p = files[0]
	}
	f, e := os.Open(p)
	if e != nil {
		return r, e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil {
		return r, e
	}
	if st.Size() > 256<<20 {
		return r, fmt.Errorf("report exceeds 256 MiB")
	}
	if e = json.NewDecoder(f).Decode(&r); e != nil {
		return r, e
	}
	if r.Schema != 1 || r.ID == "" {
		return r, fmt.Errorf("unsupported report schema")
	}
	return r, nil
}

type Change struct {
	IP       string `json:"ip"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	Before   string `json:"before"`
	After    string `json:"after"`
	Kind     string `json:"kind"`
}

func Diff(a, b Report) []Change {
	type key struct {
		ip    string
		port  int
		proto string
	}
	old := map[key]Result{}
	for _, h := range a.Hosts {
		for _, v := range h.Results {
			old[key{h.IP, v.Port, v.Protocol}] = v
		}
	}
	out := []Change{}
	for _, h := range b.Hosts {
		for _, v := range h.Results {
			k := key{h.IP, v.Port, v.Protocol}
			p, ok := old[k]
			if !ok {
				out = append(out, Change{k.ip, k.port, k.proto, "not observed", v.State, "coverage_added"})
				continue
			}
			delete(old, k)
			if p.State != v.State {
				out = append(out, Change{k.ip, k.port, k.proto, p.State, v.State, "state_changed"})
			}
			if p.Service != nil && v.Service != nil && p.Service.Evidence != "port_hint_only" && v.Service.Evidence != "port_hint_only" {
				x, y := p.Service.Name+" "+p.Service.Product, v.Service.Name+" "+v.Service.Product
				if x != y {
					out = append(out, Change{k.ip, k.port, k.proto, x, y, "service_changed"})
				}
				if p.Service.TLS != nil && v.Service.TLS != nil && p.Service.TLS.SHA256 != v.Service.TLS.SHA256 {
					out = append(out, Change{k.ip, k.port, k.proto, p.Service.TLS.SHA256, v.Service.TLS.SHA256, "certificate_changed"})
				}
			}
		}
	}
	for k, p := range old {
		out = append(out, Change{k.ip, k.port, k.proto, p.State, "not observed", "coverage_removed"})
	}
	sort.Slice(out, func(i, j int) bool {
		x, y := out[i], out[j]
		if x.IP != y.IP {
			return x.IP < y.IP
		}
		if x.Port != y.Port {
			return x.Port < y.Port
		}
		if x.Protocol != y.Protocol {
			return x.Protocol < y.Protocol
		}
		return x.Kind < y.Kind
	})
	return out
}
