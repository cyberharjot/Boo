package boo

import (
	"time"
)

const Version = "1.0.0"

type Target struct {
	IP   string `json:"ip"`
	Name string `json:"name,omitempty"`
}
type Config struct {
	Targets    []Target      `json:"targets"`
	Ports      []int         `json:"ports"`
	Protocols  []string      `json:"protocols"`
	Workers    int           `json:"workers"`
	Rate       int           `json:"rate_per_second"`
	Timeout    time.Duration `json:"timeout_ns"`
	Retries    int           `json:"retries"`
	Identify   bool          `json:"identify"`
	ReverseDNS bool          `json:"reverse_dns"`
	Discovery  bool          `json:"discovery"`
}
type Certificate struct {
	Subject           string    `json:"subject"`
	Issuer            string    `json:"issuer"`
	DNSNames          []string  `json:"dns_names,omitempty"`
	NotBefore         time.Time `json:"not_before"`
	NotAfter          time.Time `json:"not_after"`
	SHA256            string    `json:"sha256"`
	Verified          bool      `json:"verified"`
	VerificationError string    `json:"verification_error,omitempty"`
	TLSVersion        string    `json:"tls_version"`
}
type Service struct {
	Name       string            `json:"name"`
	Evidence   string            `json:"evidence"`
	Banner     string            `json:"banner,omitempty"`
	Product    string            `json:"product,omitempty"`
	HTTPStatus int               `json:"http_status,omitempty"`
	Headers    map[string]string `json:"headers,omitempty"`
	TLS        *Certificate      `json:"tls,omitempty"`
}
type Finding struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
	Advice   string `json:"advice"`
}
type Result struct {
	IP         string    `json:"ip"`
	Port       int       `json:"port"`
	Protocol   string    `json:"protocol"`
	State      string    `json:"state"`
	Reason     string    `json:"reason"`
	Confidence string    `json:"confidence"`
	LatencyMS  float64   `json:"latency_ms"`
	Attempts   int       `json:"attempts"`
	ObservedAt time.Time `json:"observed_at"`
	Service    *Service  `json:"service,omitempty"`
	Findings   []Finding `json:"findings,omitempty"`
}
type Host struct {
	IP           string   `json:"ip"`
	Name         string   `json:"name,omitempty"`
	ReverseNames []string `json:"reverse_names,omitempty"`
	State        string   `json:"state"`
	Results      []Result `json:"results"`
}
type Report struct {
	Schema   int       `json:"schema"`
	Version  string    `json:"version"`
	ID       string    `json:"id"`
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished"`
	Complete bool      `json:"complete"`
	Expected int       `json:"expected"`
	Observed int       `json:"observed"`
	Config   Config    `json:"config"`
	Hosts    []Host    `json:"hosts"`
}
