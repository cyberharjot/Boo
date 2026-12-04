package boo

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sort"
	"strconv"
	"sync"
	"syscall"
	"time"
)

func Validate(c Config) error {
	if len(c.Targets) == 0 || len(c.Targets) > 256 || len(c.Ports) == 0 || len(c.Protocols) == 0 {
		return fmt.Errorf("empty or oversized assessment")
	}
	if c.Workers < 1 || c.Workers > 128 || c.Rate < 1 || c.Rate > 1000 || c.Timeout < 100*time.Millisecond || c.Timeout > 30*time.Second || c.Retries < 0 || c.Retries > 2 {
		return fmt.Errorf("invalid resource settings: workers 1–128, rate 1–1000, timeout 100ms–30s, retries 0–2")
	}
	if len(c.Targets)*len(c.Ports)*len(c.Protocols) > 300000 {
		return fmt.Errorf("assessment exceeds 300000 observations")
	}
	seenPorts := map[int]bool{}
	for _, p := range c.Ports {
		if p < 1 || p > 65535 || seenPorts[p] {
			return fmt.Errorf("invalid or duplicate port %d", p)
		}
		seenPorts[p] = true
	}
	seenProtocols := map[string]bool{}
	for _, p := range c.Protocols {
		if (p != "tcp" && p != "udp") || seenProtocols[p] {
			return fmt.Errorf("invalid or duplicate protocol %s", p)
		}
		seenProtocols[p] = true
	}
	seenTargets := map[string]bool{}
	publicCount := 0
	for _, t := range c.Targets {
		a, e := netip.ParseAddr(t.IP)
		if e != nil || !a.IsValid() || a.IsUnspecified() || a.IsMulticast() || (!a.IsGlobalUnicast() && !local(a)) || a.String() != a.Unmap().String() || seenTargets[t.IP] {
			return fmt.Errorf("invalid or duplicate target %q", t.IP)
		}
		seenTargets[t.IP] = true
		if !local(a) {
			publicCount++
		}
	}
	if publicCount > 1 || (publicCount > 0 && (c.Workers > 16 || c.Rate > 50 || len(c.Ports) > 1024)) {
		return fmt.Errorf("public scope exceeds resource limits")
	}
	return nil
}

type job struct {
	target   Target
	port     int
	protocol string
}

func Scan(ctx context.Context, c Config, progress func(int, int)) (Report, error) {
	if e := Validate(c); e != nil {
		return Report{}, e
	}
	id := make([]byte, 12)
	if _, e := rand.Read(id); e != nil {
		return Report{}, e
	}
	r := Report{Schema: 1, Version: Version, ID: hex.EncodeToString(id), Started: time.Now().UTC(), Config: c, Expected: len(c.Targets) * len(c.Ports) * len(c.Protocols), Hosts: make([]Host, 0, len(c.Targets))}
	index := map[string]int{}
	for _, t := range c.Targets {
		index[t.IP] = len(r.Hosts)
		r.Hosts = append(r.Hosts, Host{IP: t.IP, Name: t.Name, State: "unknown", Results: []Result{}})
	}
	jobs := make(chan job)
	results := make(chan Result, c.Workers)
	ticker := time.NewTicker(time.Second / time.Duration(c.Rate))
	defer ticker.Stop()
	var wg sync.WaitGroup
	for i := 0; i < c.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if ctx.Err() != nil {
					return
				}
				v := observe(ctx, j, c, ticker.C)
				if v.Attempts == 0 {
					return
				}
				results <- v
			}
		}()
	}
	go func() {
		defer close(jobs)
		for _, p := range c.Ports {
			for _, t := range c.Targets {
				for _, proto := range c.Protocols {
					select {
					case jobs <- job{t, p, proto}:
					case <-ctx.Done():
						return
					}
				}
			}
		}
	}()
	go func() { wg.Wait(); close(results) }()
	for v := range results {
		h := &r.Hosts[index[v.IP]]
		h.Results = append(h.Results, v)
		if v.State == "open" || v.State == "closed" {
			h.State = "responsive"
		}
		r.Observed++
		if progress != nil {
			progress(r.Observed, r.Expected)
		}
	}
	for i := range r.Hosts {
		h := &r.Hosts[i]
		sort.Slice(h.Results, func(i, j int) bool {
			a, b := h.Results[i], h.Results[j]
			if a.Port != b.Port {
				return a.Port < b.Port
			}
			return a.Protocol < b.Protocol
		})

	}
	if c.ReverseDNS && ctx.Err() == nil {
		dnsctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		dnsJobs := make(chan int, len(r.Hosts))
		for i := range r.Hosts {
			if r.Hosts[i].State == "responsive" {
				dnsJobs <- i
			}
		}
		close(dnsJobs)
		var dw sync.WaitGroup
		for j := 0; j < 8; j++ {
			dw.Add(1)
			go func() {
				defer dw.Done()
				for i := range dnsJobs {
					if dnsctx.Err() != nil {
						return
					}
					r.Hosts[i].ReverseNames, _ = net.DefaultResolver.LookupAddr(dnsctx, r.Hosts[i].IP)
				}
			}()
		}
		dw.Wait()
		cancel()
	}
	r.Finished = time.Now().UTC()
	r.Complete = r.Observed == r.Expected && ctx.Err() == nil
	return r, nil
}
func classify(err error, proto string) (string, string, string) {
	if err == nil {
		return "open", "response received", "high"
	}
	if errors.Is(err, context.Canceled) {
		return "unknown", "assessment cancelled", "low"
	}
	if errors.Is(err, syscall.ECONNREFUSED) || (runtime.GOOS == "windows" && (errors.Is(err, syscall.Errno(10061)) || (proto == "udp" && errors.Is(err, syscall.Errno(10054))))) {
		return "closed", "connection refused by network stack", "high"
	}
	if errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) || (runtime.GOOS == "windows" && (errors.Is(err, syscall.Errno(10051)) || errors.Is(err, syscall.Errno(10065)))) {
		return "unreachable", "network or host unreachable", "medium"
	}
	if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) || (runtime.GOOS == "windows" && errors.Is(err, syscall.Errno(10060))) {
		if proto == "udp" {
			return "open|filtered", "no UDP response before deadline", "low"
		}
		return "filtered", "TCP timeout; filtering or packet loss possible", "low"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		if proto == "udp" {
			return "open|filtered", "no UDP response before deadline", "low"
		}
		return "filtered", "TCP timeout; filtering or packet loss possible", "low"
	}
	return "unknown", err.Error(), "low"
}
func observe(ctx context.Context, j job, c Config, ticks <-chan time.Time) Result {
	r := Result{IP: j.target.IP, Port: j.port, Protocol: j.protocol, State: "unknown", Confidence: "low"}
	for attempt := 0; attempt <= c.Retries; attempt++ {
		select {
		case <-ctx.Done():
			return r
		case <-ticks:
		}
		r.Attempts++
		r.LatencyMS = 0
		r.Service = nil
		r.Findings = nil
		start := time.Now()
		probeCtx, cancel := context.WithTimeout(ctx, c.Timeout)
		addr := net.JoinHostPort(j.target.IP, strconv.Itoa(j.port))
		conn, err := (&net.Dialer{}).DialContext(probeCtx, j.protocol, addr)
		if err == nil {
			stop := context.AfterFunc(ctx, func() { conn.Close() })
			if err = conn.SetDeadline(start.Add(c.Timeout)); err != nil {
				stop()
				conn.Close()
				cancel()
				r.State, r.Reason, r.Confidence = classify(err, j.protocol)
				r.ObservedAt = time.Now().UTC()
				return r
			}
			if j.protocol == "udp" {
				err = udpProbe(conn, j.port, &r)
			} else if c.Identify { // Record connect latency before application probes.
				r.LatencyMS = float64(time.Since(start)) / float64(time.Millisecond)
				r.Service = identify(conn, j.target, j.port, c.Timeout)
				if r.Service != nil {
					r.Findings = assess(r.Service, j.port)
				}
			}
			stop()
			conn.Close()
		}
		if r.LatencyMS == 0 {
			r.LatencyMS = float64(time.Since(start)) / float64(time.Millisecond)
		}
		if ctx.Err() != nil && err != nil {
			err = ctx.Err()
		}
		r.State, r.Reason, r.Confidence = classify(err, j.protocol)
		if r.State == "open" && j.protocol == "tcp" {
			r.Reason = "TCP connection established"
		}
		if r.State == "open" && j.protocol == "udp" {
			r.Reason = "UDP datagram received"
		}
		r.ObservedAt = time.Now().UTC()
		cancel()
		if r.State == "open" || r.State == "closed" || r.State == "unreachable" || ctx.Err() != nil {
			break
		}
	}
	return r
}
