package boo

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestParsePorts(t *testing.T) {
	p, e := ParsePorts("443,80,79-81,80")
	if e != nil || fmt.Sprint(p) != "[79 80 81 443]" {
		t.Fatal(p, e)
	}
	p, e = ParsePorts("all")
	if e != nil || len(p) != 65535 {
		t.Fatal(len(p), e)
	}
	for _, v := range []string{"0", "65536", "2-1", "foo", "1,", ""} {
		if _, e := ParsePorts(v); e == nil {
			t.Fatal(v)
		}
	}
}
func TestResolve(t *testing.T) {
	ctx := context.Background()
	r, e := Resolve(ctx, []string{"192.168.1.0/29", "192.168.1.2", "::1"}, []string{"192.168.1.3"}, false)
	if e != nil || len(r) != 6 {
		t.Fatal(r, e)
	}
	for _, v := range []string{"0.0.0.0", "224.0.0.1", "8.8.8.8", "10.0.0.0/8", "http://localhost"} {
		if _, e := Resolve(ctx, []string{v}, nil, false); e == nil {
			t.Fatal(v)
		}
	}
	if _, e := Resolve(ctx, []string{"8.8.8.0/24"}, nil, true); e == nil {
		t.Fatal("public CIDR allowed")
	}
	if _, e := Resolve(ctx, []string{"8.8.8.8,1.1.1.1"}, nil, true); e == nil {
		t.Fatal("multiple public IPs allowed")
	}
	if !local(netip.MustParseAddr("::1")) {
		t.Fatal("loopback")
	}
}
func TestClassify(t *testing.T) {
	for _, c := range []struct {
		e    error
		p, w string
	}{{nil, "tcp", "open"}, {syscall.ECONNREFUSED, "tcp", "closed"}, {context.DeadlineExceeded, "udp", "open|filtered"}, {context.DeadlineExceeded, "tcp", "filtered"}, {context.Canceled, "tcp", "unknown"}, {errors.New("unknown"), "tcp", "unknown"}} {
		s, _, _ := classify(c.e, c.p)
		if s != c.w {
			t.Fatalf("got %s want %s", s, c.w)
		}
	}
}
func config(ports []int, proto string) Config {
	return Config{Targets: []Target{{IP: "127.0.0.1"}}, Ports: ports, Protocols: []string{proto}, Workers: 4, Rate: 1000, Timeout: 500 * time.Millisecond, Retries: 0, Identify: true}
}
func TestTCPGroundTruth(t *testing.T) {
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			fmt.Fprint(c, "SSH-2.0-BooLab_1.0\r\n")
			c.Close()
		}
	}()
	closed, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	cp := closed.Addr().(*net.TCPAddr).Port
	closed.Close()
	p := l.Addr().(*net.TCPAddr).Port
	r, e := Scan(context.Background(), config([]int{p, cp}, "tcp"), nil)
	if e != nil || !r.Complete || r.Observed != 2 {
		t.Fatal(r, e)
	}
	for _, v := range r.Hosts[0].Results {
		if v.Port == p && (v.State != "open" || v.Service == nil || v.Service.Name != "ssh" || v.Service.Evidence != "protocol_banner") {
			t.Fatal(v)
		}
		if v.Port == cp && v.State != "closed" {
			t.Fatal(v)
		}
	}
}
func TestUDP(t *testing.T) {
	l, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	go func() {
		b := make([]byte, 128)
		_, a, e := l.ReadFromUDP(b)
		if e == nil {
			l.WriteToUDP([]byte("lab"), a)
		}
	}()
	p := l.LocalAddr().(*net.UDPAddr).Port
	r, e := Scan(context.Background(), config([]int{p}, "udp"), nil)
	if e != nil || r.Hosts[0].Results[0].State != "open" {
		t.Fatal(r, e)
	}
}
func TestUDPSilent(t *testing.T) {
	l, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	p := l.LocalAddr().(*net.UDPAddr).Port
	c := config([]int{p}, "udp")
	c.Timeout = 100 * time.Millisecond
	r, e := Scan(context.Background(), c, nil)
	if e != nil || r.Hosts[0].Results[0].State != "open|filtered" {
		t.Fatal(r, e)
	}
}
func TestHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "HEAD" {
			t.Error(r.Method)
		}
		w.Header().Set("Server", "BooLab")
		w.WriteHeader(204)
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	c, e := net.Dial("tcp", addr)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	s := identify(c, Target{IP: "127.0.0.1"}, 80, time.Second)
	if s.Evidence != "http_response" || s.HTTPStatus != 204 || s.Product != "BooLab" {
		t.Fatal(s)
	}
	if len(assess(s, 80)) != 1 {
		t.Fatal("cleartext finding missing")
	}
}
func TestTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=10")
		w.WriteHeader(200)
	}))
	defer srv.Close()
	c, e := net.Dial("tcp", strings.TrimPrefix(srv.URL, "https://"))
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	s := identify(c, Target{IP: "127.0.0.1"}, 443, time.Second)
	if s.Name != "https" || s.TLS == nil || s.TLS.SHA256 == "" || s.TLS.Verified {
		t.Fatal(s)
	}
}
func TestCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r, e := Scan(ctx, config([]int{80}, "tcp"), nil)
	if e != nil || r.Complete || r.Observed != 0 {
		t.Fatal(r, e)
	}
}
func TestReportsHistoryDiff(t *testing.T) {
	t.Setenv("BOO_HOME", t.TempDir())
	r := Report{ID: "test", Version: Version, Schema: 1, Complete: true, Started: time.Now(), Finished: time.Now(), Expected: 1, Observed: 1, Hosts: []Host{{IP: "127.0.0.1", Results: []Result{{IP: "127.0.0.1", Port: 80, Protocol: "tcp", State: "open", Service: &Service{Name: "http", Evidence: "http_response", Product: "<script>alert(1)</script>"}}}}}}
	for _, f := range []string{"text", "json", "csv", "xml", "html"} {
		var b bytes.Buffer
		if e := Export(&b, r, f, true); e != nil || b.Len() == 0 {
			t.Fatal(f, e)
		}
		if f == "html" && strings.Contains(b.String(), "<script>alert(1)</script>") {
			t.Fatal("unsafe HTML")
		}
	}
	p, e := Save(r)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(p); e != nil {
		t.Fatal(e)
	}
	a, e := Load("latest")
	if e != nil || a.ID != r.ID {
		t.Fatal(a, e)
	}
	var b Report
	raw, _ := json.Marshal(a)
	json.Unmarshal(raw, &b)
	b.Hosts[0].Results[0].State = "closed"
	changes := Diff(a, b)
	if len(changes) != 1 || changes[0].Kind != "state_changed" {
		t.Fatal(changes)
	}
	b.Hosts[0].Results = nil
	changes = Diff(a, b)
	if len(changes) != 1 || changes[0].Kind != "coverage_removed" {
		t.Fatal(changes)
	}
	if _, e = Load(filepath.Join(t.TempDir(), "no.json")); e == nil {
		t.Fatal("missing report")
	}
}
func TestValidate(t *testing.T) {
	c := config([]int{80}, "tcp")
	c.Workers = 129
	if Validate(c) == nil {
		t.Fatal("unbounded workers")
	}
	c.Workers = 1
	c.Rate = 0
	if Validate(c) == nil {
		t.Fatal("zero rate")
	}
}
func FuzzParsePorts(f *testing.F) {
	for _, s := range []string{"80", "1-2", "0", "all", "65535-99999"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		p, e := ParsePorts(s)
		if e == nil {
			for i, v := range p {
				if v < 1 || v > 65535 || (i > 0 && p[i-1] >= v) {
					t.Fatal("invalid output")
				}
			}
		}
	})
}

func TestProfiles(t *testing.T) {
	for _, p := range []struct {
		name  string
		count int
	}{{"quick", 36}, {"standard", 100}, {"web", 10}} {
		ports, e := ParsePorts(p.name)
		if e != nil || len(ports) != p.count {
			t.Fatalf("%s: %d ports, %v", p.name, len(ports), e)
		}
	}
}
func TestPreviewScopeDoesNotRelaxScanScope(t *testing.T) {
	ctx := context.Background()
	inputs := []string{"192.0.2.1", "198.51.100.1"}
	preview, e := PreviewScope(ctx, inputs, nil)
	if e != nil || len(preview) != 2 {
		t.Fatal(preview, e)
	}
	if _, e = Resolve(ctx, inputs, nil, true); e == nil || !strings.Contains(e.Error(), "2 public IPs") {
		t.Fatal(e)
	}
	if _, e = Resolve(ctx, inputs, nil, false); e == nil {
		t.Fatal("public scan accepted without opt in")
	}
}
func TestSummaryNoOpenPorts(t *testing.T) {
	r := Report{Version: Version, Complete: true, Expected: 2, Observed: 2, Hosts: []Host{{IP: "127.0.0.1", State: "responsive", Results: []Result{{Port: 80, State: "closed", Protocol: "tcp"}, {Port: 81, State: "filtered", Protocol: "tcp"}}}}}
	var b bytes.Buffer
	if e := Text(&b, r, false); e != nil {
		t.Fatal(e)
	}
	for _, s := range []string{"0 open, 1 closed, 1 filtered", "No open ports detected", "1/1 responsive hosts", "do not establish"} {
		if !strings.Contains(b.String(), s) {
			t.Fatalf("missing %q: %s", s, b.String())
		}
	}
	if strings.Contains(b.String(), "EVIDENCE / REASON") {
		t.Fatal("empty table")
	}
	b.Reset()
	if e := Text(&b, r, true); e != nil || !strings.Contains(b.String(), "80/tcp") {
		t.Fatal(b.String(), e)
	}
}
