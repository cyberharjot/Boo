package boo

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
	"unicode"
)

var hints = map[int]string{81: "http", 5000: "http", 8008: "http", 389: "ldap", 636: "ldaps", 1883: "mqtt", 5985: "http", 5986: "https", 2376: "docker-tls", 9090: "http", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios", 143: "imap", 443: "https", 445: "smb", 465: "smtps", 587: "submission", 631: "ipp", 993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle", 2049: "nfs", 2375: "docker", 3000: "http", 3306: "mysql", 3389: "rdp", 5432: "postgresql", 5672: "amqp", 5900: "vnc", 6379: "redis", 8000: "http", 8080: "http", 8443: "https", 8888: "http", 9000: "unknown", 9200: "http", 27017: "mongodb"}

func clean(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		if r == '\r' || r == '\n' || r == '\t' {
			return ' '
		}
		return -1
	}, s))
}
func PortHint(port int) string {
	if s := hints[port]; s != "" {
		return s
	}
	return "unknown"
}
func identify(conn net.Conn, t Target, port int, timeout time.Duration) *Service {
	hint := PortHint(port)
	s := &Service{Name: hint, Evidence: "port_hint_only"}
	host := t.Name
	if host == "" {
		host = t.IP
	}
	if hint == "https" || hint == "smtps" || hint == "imaps" || hint == "pop3s" || hint == "ldaps" || hint == "docker-tls" {
		tc := tls.Client(conn, &tls.Config{ServerName: host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
		if err := tc.Handshake(); err != nil {
			return s
		}
		state := tc.ConnectionState()
		s.Name = "tls"
		s.Evidence = "tls_handshake"
		if len(state.PeerCertificates) > 0 {
			leaf := state.PeerCertificates[0]
			sum := sha256.Sum256(leaf.Raw)
			cert := &Certificate{Subject: clean(leaf.Subject.String()), Issuer: clean(leaf.Issuer.String()), DNSNames: leaf.DNSNames, NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter, SHA256: hex.EncodeToString(sum[:]), TLSVersion: tls.VersionName(state.Version)}
			inter := x509.NewCertPool()
			for _, v := range state.PeerCertificates[1:] {
				inter.AddCert(v)
			}
			_, err := leaf.Verify(x509.VerifyOptions{DNSName: host, Intermediates: inter})
			cert.Verified = err == nil
			if err != nil {
				cert.VerificationError = clean(err.Error())
			}
			s.TLS = cert
		}
		if hint == "https" {
			webProbe(tc, host, port, s, true)
		}
		return s
	}
	if hint == "http" {
		webProbe(conn, host, port, s, false)
		return s
	}
	// Observe only a small unsolicited greeting on other ports. Never send credentials or arbitrary commands.
	// Respect the deadline already set by the caller; do not extend it.
	b := make([]byte, 512)
	n, _ := conn.Read(b)
	if n == 0 {
		return s
	}
	raw := string(b[:n])
	s.Banner = clean(raw)
	switch {
	case mysqlGreeting(b[:n]) != "":
		s.Name = "mysql"
		s.Product = mysqlGreeting(b[:n])
		s.Banner = ""
		s.Evidence = "protocol_banner"
	case strings.HasPrefix(raw, "SSH-"):
		s.Name = "ssh"
		s.Product = s.Banner
		s.Evidence = "protocol_banner"
	case strings.HasPrefix(raw, "RFB "):
		s.Name = "vnc"
		s.Evidence = "protocol_banner"
	case strings.HasPrefix(raw, "+OK") && strings.Contains(strings.ToLower(raw), "pop"):
		s.Name = "pop3"
		s.Evidence = "protocol_banner"
	case strings.HasPrefix(raw, "* OK") && strings.Contains(strings.ToLower(raw), "imap"):
		s.Name = "imap"
		s.Evidence = "protocol_banner"
	case strings.HasPrefix(raw, "220") && strings.Contains(strings.ToLower(raw), "smtp"):
		s.Name = "smtp"
		s.Evidence = "protocol_banner"
	case strings.HasPrefix(raw, "220") && strings.Contains(strings.ToLower(raw), "ftp"):
		s.Name = "ftp"
		s.Evidence = "protocol_banner"
	default:
		s.Evidence = "unclassified_banner"
	}
	return s
}

// A MySQL protocol-10 initial greeting contains a length-prefixed packet,
// sequence zero, version marker, and a NUL-terminated server version.
// Reject truncated or implausible greetings rather than relying on a port hint.
func mysqlGreeting(b []byte) string {
	if len(b) < 12 || b[3] != 0 || b[4] != 10 {
		return ""
	}
	size := int(b[0]) | int(b[1])<<8 | int(b[2])<<16
	if size < 12 || size+4 > len(b) {
		return ""
	}
	rest := b[5 : 4+size]
	end := 0
	for end < len(rest) && rest[end] != 0 {
		end++
	}
	if end < 3 || end > 100 || end+6 > len(rest) {
		return ""
	}
	version := string(rest[:end])
	if version[0] < '0' || version[0] > '9' || !strings.Contains(version, ".") {
		return ""
	}
	for _, c := range version {
		if c < 32 || c > 126 {
			return ""
		}
	}
	return version
}
func webProbe(conn net.Conn, host string, port int, s *Service, secure bool) { // No redirects, cookies, credentials, or response body collection.
	authority := net.JoinHostPort(host, fmt.Sprint(port))
	if strings.ContainsAny(authority, "\r\n") {
		return
	}
	if _, e := fmt.Fprintf(conn, "HEAD / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Boo/%s\r\nConnection: close\r\n\r\n", authority, Version); e != nil {
		return
	}
	reader := bufio.NewReader(io.LimitReader(conn, 32768))
	res, e := http.ReadResponse(reader, &http.Request{Method: "HEAD"})
	if e != nil {
		return
	}
	res.Body.Close()
	s.Name = "http"
	if secure {
		s.Name = "https"
	}
	s.Evidence = "http_response"
	s.HTTPStatus = res.StatusCode
	s.Product = clean(res.Header.Get("Server"))
	s.Headers = map[string]string{}
	for _, k := range []string{"Server", "Content-Type", "Strict-Transport-Security", "X-Content-Type-Options", "X-Frame-Options", "Content-Security-Policy"} {
		if v := res.Header.Get(k); v != "" {
			s.Headers[k] = clean(v)
		}
	}
}
func udpProbe(c net.Conn, port int, r *Result) error {
	var payload []byte
	if port == 53 {
		payload = []byte{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 7, 'i', 'n', 'v', 'a', 'l', 'i', 'd', 0, 0, 1, 0, 1}
		if _, e := rand.Read(payload[:2]); e != nil {
			return e
		}
	} else {
		payload = []byte{}
	}
	if _, e := c.Write(payload); e != nil {
		return e
	}
	b := make([]byte, 4096)
	n, e := c.Read(b)
	if e != nil {
		return e
	}
	if port == 53 && n >= 12 && b[0] == payload[0] && b[1] == payload[1] && b[2]&128 != 0 {
		r.Service = &Service{Name: "dns", Evidence: "dns_response"}
	}
	return nil
}
func assess(s *Service, port int) []Finding {
	var f []Finding
	add := func(id, severity, message, advice string) { f = append(f, Finding{id, severity, message, advice}) }
	if s.TLS != nil {
		now := time.Now()
		if now.After(s.TLS.NotAfter) {
			add("tls-expired", "medium", "TLS certificate is expired", "Renew the certificate and verify deployment.")
		} else if s.TLS.NotAfter.Sub(now) < 30*24*time.Hour {
			add("tls-expiring", "low", "TLS certificate expires within 30 days", "Plan renewal before expiry.")
		}
		if !s.TLS.Verified {
			add("tls-unverified", "info", "TLS certificate could not be verified with local trust and target name", "Review trust chain and hostname; private CAs and IP scans may explain this.")
		}
	}
	if s.Evidence == "http_response" && s.Name == "http" {
		add("cleartext-http", "info", "HTTP responded without transport encryption", "Use HTTPS where sensitive data is handled.")
	}
	if s.Name == "https" && s.Evidence == "http_response" && s.Headers["Strict-Transport-Security"] == "" {
		add("hsts-absent", "info", "HSTS absent in this HEAD response", "Review whether HSTS is appropriate for this endpoint.")
	}
	if (s.Name == "ftp" || s.Name == "telnet") && s.Evidence == "protocol_banner" {
		add("cleartext-protocol", "info", "A potentially cleartext protocol was identified", "Consider an encrypted alternative; configuration was not authenticated.")
	}
	return f
}
