package boo

import (
	"strings"
	"testing"
	"time"
)

func TestSavedScope(t *testing.T) {
	t.Setenv("BOO_HOME", t.TempDir())
	a := Approval{Target: "Example.INVALID.", IP: "192.0.2.1", Expires: time.Now().Add(time.Hour)}
	if e := SaveApproval(a); e != nil {
		t.Fatal(e)
	}
	ts := []Target{{IP: "192.0.2.1", Name: "example.invalid"}, {IP: "192.0.2.2", Name: "example.invalid"}}
	got, skip, e := SelectApproved(ts, false)
	if e != nil || len(got) != 1 || got[0].IP != a.IP || len(skip) != 1 {
		t.Fatal(got, skip, e)
	}
	if _, _, e = SelectApproved(ts[1:], false); e == nil || !strings.Contains(e.Error(), "no longer includes") {
		t.Fatal(e)
	}
	if _, _, e = SelectApproved([]Target{{IP: "127.0.0.1", Name: "example.invalid"}}, false); e == nil {
		t.Fatal("DNS rebind to local allowed")
	}
	if _, _, e = SelectApproved([]Target{{IP: a.IP}}, false); e == nil {
		t.Fatal("hostname approval inherited by explicit IP")
	}
	if l, e := Approvals(); e != nil || len(l) != 1 {
		t.Fatal(l, e)
	}
	if e = RevokeApproval("example.invalid"); e != nil {
		t.Fatal(e)
	}
	if _, _, e = SelectApproved(ts, false); e == nil {
		t.Fatal("revoked scope still accepted")
	}
}
func TestThorough(t *testing.T) {
	p, e := ParsePorts("thorough")
	if e != nil || len(p) != 1000 {
		t.Fatal(len(p), e)
	}
	for i := 1; i < len(p); i++ {
		if p[i] <= p[i-1] {
			t.Fatal("not unique sorted")
		}
	}
}
func TestValidateDuplicates(t *testing.T) {
	c := config([]int{80, 80}, "tcp")
	if Validate(c) == nil {
		t.Fatal("duplicate ports")
	}
	c = config([]int{80}, "tcp")
	c.Targets = append(c.Targets, c.Targets[0])
	if Validate(c) == nil {
		t.Fatal("duplicate target")
	}
}
func TestEnginePublicLimits(t *testing.T) {
	c := config([]int{80}, "tcp")
	c.Targets = []Target{{IP: "192.0.2.1"}}
	if Validate(c) == nil {
		t.Fatal("public rate cap absent")
	}
	c.Rate = 50
	if e := Validate(c); e != nil {
		t.Fatal(e)
	}
}

func TestMySQLGreeting(t *testing.T) {
	payload := append([]byte{10}, []byte("8.0.36\x00")...)
	payload = append(payload, make([]byte, 20)...)
	b := append([]byte{byte(len(payload)), 0, 0, 0}, payload...)
	if v := mysqlGreeting(b); v != "8.0.36" {
		t.Fatal(v)
	}
	for _, v := range [][]byte{nil, b[:10], []byte("SSH-2.0-Example"), {255, 255, 255, 0, 10, 49, 46, 48, 0, 0, 0, 0}} {
		if mysqlGreeting(v) != "" {
			t.Fatal("accepted malformed greeting")
		}
	}
}
