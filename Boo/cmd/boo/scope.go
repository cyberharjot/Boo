package main

import (
	"boo.local/boo/internal/boo"
	"bufio"
	"context"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"
)

func authorize(ctx context.Context, args []string) error {
	if len(args) != 1 || strings.ContainsAny(args[0], ",/") {
		return fmt.Errorf("usage: boo authorize TARGET (one hostname or IP; no probes)")
	}
	target := args[0]
	c, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	ts, e := boo.PreviewScope(c, []string{target}, nil)
	if e != nil {
		return e
	}
	var ips []string
	for _, t := range ts {
		if !boo.IsLocalIP(t.IP) {
			ips = append(ips, t.IP)
		}
	}
	if len(ips) == 0 {
		fmt.Println("Local/private addresses do not require a saved public scope. Scan only with permission.")
		return nil
	}
	fmt.Fprintln(os.Stderr, "Review the public IPs below. Owning a hostname is not necessarily permission to assess a shared server or CDN.")
	for _, ip := range ips {
		fmt.Fprintln(os.Stderr, "  ", ip)
	}
	fmt.Fprintln(os.Stderr, "Only an explicitly approved IP will be scanned. Approval expires after 30 days.")
	fmt.Fprint(os.Stderr, "Enter the exact IP you have permission to assess (or press Enter to cancel): ")
	reader := bufio.NewReader(os.Stdin)
	line, e := reader.ReadString('\n')
	if e != nil {
		return fmt.Errorf("approval cancelled: %w", e)
	}
	a, e := netip.ParseAddr(strings.TrimSpace(line))
	if e != nil {
		return fmt.Errorf("approval cancelled or invalid address")
	}
	ip := a.Unmap().String()
	found := false
	for _, v := range ips {
		if v == ip {
			found = true
		}
	}
	if !found {
		return fmt.Errorf("address was not in the displayed DNS scope")
	}
	fmt.Fprint(os.Stderr, "Type AUTHORIZE to confirm that you have permission for this IP: ")
	line, e = reader.ReadString('\n')
	if e != nil || strings.TrimSpace(line) != "AUTHORIZE" {
		return fmt.Errorf("approval cancelled")
	}
	if e = boo.SaveApproval(boo.Approval{Target: target, IP: ip, Expires: time.Now().Add(30 * 24 * time.Hour)}); e != nil {
		return e
	}
	fmt.Printf("Saved scope: %s -> %s (30 days). You can now use boo %s without the two legacy flags.\n", target, ip, target)
	return nil
}
