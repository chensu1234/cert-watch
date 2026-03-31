// Package certwatch provides core SSL/TLS certificate checking functionality.
package certwatch

import (
	"crypto/tls"
	"crypto/x509/pkix"
	"fmt"
	"net"
	"strings"
	"time"
)

// CertInfo holds detailed information about a checked certificate.
type CertInfo struct {
	Domain       string
	Issuer       string
	Subject      string
	NotBefore    time.Time
	NotAfter     time.Time
	DaysLeft     int
	IsValid      bool
	ErrorMessage string
}

// CheckResult aggregates all certificate check results.
type CheckResult struct {
	Certs      []CertInfo
	Summary    Summary
	TotalCount int
	WarnCount  int
	CritCount  int
	OKCount    int
}

// Summary provides an overview of the check run.
type Summary struct {
	Timestamp   time.Time
	TotalChecks int
	Warnings    int
	Critical    int
	OK          int
}

// CheckParams controls how certificate checks are performed.
type CheckParams struct {
	WarningDays  int
	CriticalDays int
	TimeoutSecs  int
}

// DefaultParams returns default checking parameters.
func DefaultParams() CheckParams {
	return CheckParams{
		WarningDays:  30,
		CriticalDays: 7,
		TimeoutSecs:  10,
	}
}

// CheckDomain connects to the given domain (with optional port) and
// retrieves the certificate chain, returning CertInfo for each certificate.
func CheckDomain(domain string, params CheckParams) ([]CertInfo, error) {
	// Append default port if not specified
	target := domain
	if !strings.Contains(domain, ":") {
		target = net.JoinHostPort(domain, "443")
	}

	// Configure TLS connection
	conf := &tls.Config{
		ServerName:         domain,
		InsecureSkipVerify: false,
		MinVersion:         tls.VersionTLS10,
	}

	// Set connection timeout
	timeout := time.Duration(params.TimeoutSecs) * time.Second
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: timeout}, "tcp", target, conf)
	if err != nil {
		return nil, fmt.Errorf("connection failed: %w", err)
	}
	defer conn.Close()

	// Get peer certificates
	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil, fmt.Errorf("no certificates returned")
	}

	now := time.Now()
	var certs []CertInfo

	for i, cert := range state.PeerCertificates {
		info := CertInfo{
			Domain:    domain,
			Issuer:    formatName(cert.Issuer),
			Subject:   formatName(cert.Subject),
			NotBefore: cert.NotBefore,
			NotAfter:  cert.NotAfter,
			DaysLeft:  int(time.Until(cert.NotAfter).Hours() / 24),
			IsValid:   now.After(cert.NotBefore) && now.Before(cert.NotAfter),
		}

		// Mark SAN/leaf certificate
		if i == 0 {
			info.Domain = domain
		}

		certs = append(certs, info)
	}

	return certs, nil
}

// formatName formats a pkix.Name as a readable single-line string.
func formatName(name pkix.Name) string {
	var parts []string
	for _, comp := range name.Organization {
		parts = append(parts, comp)
	}
	if name.CommonName != "" && !contains(parts, name.CommonName) {
		parts = append(parts, name.CommonName)
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, " / ")
}

func contains(slice []string, item string) bool {
	for _, s := range slice {
		if s == item {
			return true
		}
	}
	return false
}

// Classify returns a status string based on days remaining and thresholds.
func Classify(daysLeft, warningDays, criticalDays int) string {
	if daysLeft <= criticalDays {
		return "CRITICAL"
	}
	if daysLeft <= warningDays {
		return "WARNING"
	}
	return "OK"
}
