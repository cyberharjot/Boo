package boo

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Approval is a user's local assertion, not evidence of ownership. It pins a
// single address; changed DNS answers never inherit authorization.
type Approval struct {
	Target  string    `json:"target"`
	IP      string    `json:"ip"`
	Expires time.Time `json:"expires"`
}

func ScopeKey(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if a, e := netip.ParseAddr(s); e == nil {
		return a.Unmap().String()
	}
	return strings.TrimSuffix(s, ".")
}
func scopeDir() (string, error) {
	d, e := HistoryDir()
	if e != nil {
		return "", e
	}
	return filepath.Join(filepath.Dir(d), "scopes"), nil
}
func scopePath(key string) (string, error) {
	d, e := scopeDir()
	if e != nil {
		return "", e
	}
	h := sha256.Sum256([]byte(ScopeKey(key)))
	return filepath.Join(d, hex.EncodeToString(h[:])+".json"), nil
}
func SaveApproval(a Approval) error {
	a.Target = ScopeKey(a.Target)
	ip, e := netip.ParseAddr(a.IP)
	if e != nil || a.Target == "" || !a.Expires.After(time.Now()) || a.Expires.After(time.Now().Add(31*24*time.Hour)) {
		return fmt.Errorf("invalid or expired scope")
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || local(ip) {
		return fmt.Errorf("saved scopes are for explicit public unicast IPs")
	}
	a.IP = ip.String()
	p, e := scopePath(a.Target)
	if e != nil {
		return e
	}
	if e = os.MkdirAll(filepath.Dir(p), 0700); e != nil {
		return e
	}
	f, e := os.CreateTemp(filepath.Dir(p), ".scope-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	e = json.NewEncoder(f).Encode(a)
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil {
		return e
	}
	if ce != nil {
		return ce
	}
	return os.Rename(f.Name(), p)
}
func readApproval(p string) (Approval, error) {
	var a Approval
	f, e := os.Open(p)
	if e != nil {
		return a, e
	}
	defer f.Close()
	e = json.NewDecoder(io.LimitReader(f, 8193)).Decode(&a)
	return a, e
}
func GetApproval(key string) (Approval, error) {
	p, e := scopePath(key)
	if e != nil {
		return Approval{}, e
	}
	a, e := readApproval(p)
	if e != nil {
		return a, e
	}
	if a.Target != ScopeKey(key) {
		return Approval{}, fmt.Errorf("scope key mismatch")
	}
	if !a.Expires.After(time.Now()) {
		return Approval{}, fmt.Errorf("saved scope expired")
	}
	return a, nil
}
func RevokeApproval(key string) error {
	p, e := scopePath(key)
	if e != nil {
		return e
	}
	return os.Remove(p)
}
func Approvals() ([]Approval, error) {
	d, e := scopeDir()
	if e != nil {
		return nil, e
	}
	es, e := os.ReadDir(d)
	if os.IsNotExist(e) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	var out []Approval
	for _, f := range es {
		if f.IsDir() || !strings.HasSuffix(f.Name(), ".json") {
			continue
		}
		a, e := readApproval(filepath.Join(d, f.Name()))
		if e != nil {
			return nil, e
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Target < out[j].Target })
	return out, nil
}
func IsLocalIP(s string) bool { a, e := netip.ParseAddr(s); return e == nil && local(a.Unmap()) }

// SelectApproved only selects currently resolved addresses covered by a saved
// exact pin. It never substitutes an expired address or follows a DNS change.
func SelectApproved(ts []Target, legacy bool) (selected []Target, omitted []Target, err error) {
	if legacy {
		n := 0
		for _, t := range ts {
			if !IsLocalIP(t.IP) {
				n++
			}
		}
		if n > 1 {
			return nil, nil, fmt.Errorf("multiple public addresses; use boo authorize TARGET to select an explicitly authorized IP")
		}
		return ts, nil, nil
	}
	groups := map[string][]Target{}
	var keys []string
	for _, t := range ts {
		key := t.Name
		if key == "" {
			key = t.IP
		}
		key = ScopeKey(key)
		if _, ok := groups[key]; !ok {
			keys = append(keys, key)
		}
		groups[key] = append(groups[key], t)
	}
	for _, key := range keys {
		a, e := GetApproval(key)
		if e != nil {
			allLocal := true
			for _, t := range groups[key] {
				if !IsLocalIP(t.IP) {
					allLocal = false
				}
			}
			if os.IsNotExist(e) && allLocal {
				selected = append(selected, groups[key]...)
				continue
			}
			return nil, nil, fmt.Errorf("no current approved scope for %s; run boo authorize %s to review the actual IP, or boo revoke %s if it is now local", key, key, key)
		}
		found := false
		for _, t := range groups[key] {
			if t.IP == a.IP {
				selected = append(selected, t)
				found = true
			} else {
				omitted = append(omitted, t)
			}
		}
		if !found {
			return nil, nil, fmt.Errorf("DNS for %s no longer includes approved IP %s; run boo authorize %s to review the new addresses", key, a.IP, key)
		}
	}
	n := 0
	for _, t := range selected {
		if !IsLocalIP(t.IP) {
			n++
		}
	}
	if n > 1 {
		return nil, nil, fmt.Errorf("one public IP per assessment; assess approved public targets separately")
	}
	return selected, omitted, nil
}
