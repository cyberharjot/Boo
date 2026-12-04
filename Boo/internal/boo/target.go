package boo

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

const CommonPorts = "21,22,23,25,53,80,110,111,135,139,143,443,445,465,587,631,993,995,1433,1521,2049,2375,3000,3306,3389,5432,5672,5900,6379,8000,8080,8443,8888,9000,9200,27017"

// StandardPorts is a curated set, not a measured popularity ranking.
const StandardPorts = CommonPorts + ",20,42,49,69,70,79,81,88,102,113,119,123,137,138,161,162,179,199,389,427,444,464,500,512,513,514,515,548,554,563,593,636,646,873,902,989,990,1080,1099,1194,1720,1723,1883,2082,2083,2181,2376,3128,3268,3269,4369,5000,5060,5061,5222,5269,5601,5985,5986,6443,7001,8008,9090,10000"
const WebPorts = "80,443,3000,5000,8000,8008,8080,8443,8888,9000"
const DiscoveryPorts = "22,80,443,445,3389,8080"
const UDPPorts = "53,123,161,500,1900,5353"

func ParsePorts(spec string) ([]int, error) {
	if spec == "-" || spec == "all" {
		spec = "1-65535"
	}
	switch spec {
	case "common", "quick":
		spec = CommonPorts
	case "standard", "thorough":
		profile := spec
		spec = StandardPorts
		if profile == "thorough" {
			base, _ := ParsePorts(StandardPorts)
			seen := map[int]bool{}
			for _, p := range base {
				seen[p] = true
			}
			for p := 1; len(base) < 1000; p++ {
				if !seen[p] {
					base = append(base, p)
					seen[p] = true
				}
			}
			sort.Ints(base)
			return base, nil
		}
	case "web":
		spec = WebPorts
	}
	if strings.TrimSpace(spec) == "" {
		return nil, fmt.Errorf("empty port selection")
	}
	seen := map[int]bool{}
	for _, part := range strings.Split(spec, ",") {
		a, b, rangeOK := strings.Cut(strings.TrimSpace(part), "-")
		x, e := strconv.Atoi(a)
		if e != nil || x < 1 || x > 65535 {
			return nil, fmt.Errorf("invalid port %q", part)
		}
		y := x
		if rangeOK {
			y, e = strconv.Atoi(b)
			if e != nil || y < x || y > 65535 {
				return nil, fmt.Errorf("invalid range %q", part)
			}
		}
		for p := x; p <= y; p++ {
			seen[p] = true
		}
	}
	out := make([]int, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Ints(out)
	return out, nil
}
func local(ip netip.Addr) bool { return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() }
func Resolve(ctx context.Context, inputs, excludes []string, public bool) ([]Target, error) {
	return resolve(ctx, inputs, excludes, public, false)
}

// PreviewScope resolves names for display only. It never runs port probes.
func PreviewScope(ctx context.Context, inputs, excludes []string) ([]Target, error) {
	return resolve(ctx, inputs, excludes, true, true)
}
func resolve(ctx context.Context, inputs, excludes []string, public, preview bool) ([]Target, error) {
	const maxHosts = 256
	byIP := map[netip.Addr]Target{}
	exIP := map[netip.Addr]bool{}
	var exPrefixes []netip.Prefix
	for _, raw := range excludes {
		for _, s := range strings.Split(raw, ",") {
			s = strings.TrimSpace(s)
			if p, e := netip.ParsePrefix(s); e == nil {
				exPrefixes = append(exPrefixes, p.Masked())
				continue
			}
			a, e := netip.ParseAddr(s)
			if e != nil {
				return nil, fmt.Errorf("exclude must be an IP or CIDR: %q", s)
			}
			exIP[a.Unmap()] = true
		}
	}
	add := func(a netip.Addr, name string) error {
		a = a.Unmap()
		if exIP[a] {
			return nil
		}
		for _, p := range exPrefixes {
			if p.Contains(a) {
				return nil
			}
		}
		if !a.IsValid() || a.IsUnspecified() || a.IsMulticast() || a.String() == "255.255.255.255" || (!a.IsGlobalUnicast() && !local(a)) {
			return fmt.Errorf("invalid unicast target: %s", a)
		}
		if a.Is6() && a.IsLinkLocalUnicast() && a.Zone() == "" {
			return fmt.Errorf("IPv6 link-local address %s needs an interface zone, e.g. %%eth0", a)
		}
		if !local(a) && !public {
			return fmt.Errorf("%s is a public address. Use `boo scope TARGET` to review DNS results first. Public assessments require --allow-public and --authorized, with permission for the underlying infrastructure", a)
		}
		if _, ok := byIP[a]; !ok {
			byIP[a] = Target{IP: a.String(), Name: name}
		}
		if len(byIP) > maxHosts {
			return fmt.Errorf("scope exceeds %d hosts", maxHosts)
		}
		return nil
	}
	for _, raw := range inputs {
		for _, s := range strings.Split(raw, ",") {
			s = strings.TrimSpace(s)
			if s == "" {
				return nil, fmt.Errorf("empty target")
			}
			if p, e := netip.ParsePrefix(s); e == nil {
				p = p.Masked()
				if p.Addr().BitLen()-p.Bits() > 8 {
					return nil, fmt.Errorf("CIDR too large (maximum 256 addresses): %s", s)
				}
				if !local(p.Addr()) {
					return nil, fmt.Errorf("public CIDR scanning is not supported")
				}
				for a := p.Addr(); p.Contains(a); a = a.Next() {
					if !a.IsValid() {
						break
					}
					if a.Is4() && p.Bits() < 31 && (a == p.Addr() || !p.Contains(a.Next())) {
						continue
					}
					if e := add(a, ""); e != nil {
						return nil, e
					}
				}
				continue
			}
			if a, e := netip.ParseAddr(s); e == nil {
				if e = add(a, ""); e != nil {
					return nil, e
				}
				continue
			}
			if strings.ContainsAny(s, "/:@ \\?#") {
				return nil, fmt.Errorf("invalid hostname %q", s)
			}
			ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip", s)
			if e != nil {
				return nil, fmt.Errorf("resolve %s: %w", s, e)
			}
			for _, a := range ips {
				if e = add(a, s); e != nil {
					return nil, e
				}
			}
		}
	}
	out := make([]Target, 0, len(byIP))
	pub := 0
	for a, t := range byIP {
		if !local(a) {
			pub++
		}
		out = append(out, t)
	}
	if pub > 1 && !preview {
		return nil, fmt.Errorf("DNS or target input includes %d public IPs; this release permits one per assessment. Run `boo scope TARGET` to review addresses. Select only an address explicitly covered by your authorization", pub)
	}
	sort.Slice(out, func(i, j int) bool { return netip.MustParseAddr(out[i].IP).Compare(netip.MustParseAddr(out[j].IP)) < 0 })
	if len(out) == 0 {
		return nil, fmt.Errorf("no targets remain")
	}
	return out, nil
}
