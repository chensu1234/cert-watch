// Package checker orchestrates certificate checks across multiple domains.
package checker

import (
	"fmt"
	"sync"
	"time"

	"github.com/chensu1234/cert-watch/internal/config"
	"github.com/chensu1234/cert-watch/pkg/certwatch"
)

// Runner manages concurrent certificate checks.
type Runner struct {
	params CheckParams
}

// CheckParams mirrors certwatch.CheckParams for the checker layer.
type CheckParams = certwatch.CheckParams

// NewRunner creates a new certificate checker Runner.
func NewRunner(cfg *config.CheckConfig) *Runner {
	params := certwatch.CheckParams{
		WarningDays:  cfg.WarningDays,
		CriticalDays: cfg.CriticalDays,
		TimeoutSecs:  cfg.Timeout,
	}
	return &Runner{params: params}
}

// CheckAll runs certificate checks for all provided domains concurrently,
// returning a CheckResult with aggregated results.
func (r *Runner) CheckAll(domains []string) *certwatch.CheckResult {
	result := &certwatch.CheckResult{
		Certs:      []certwatch.CertInfo{},
		Summary:    certwatch.Summary{Timestamp: time.Now()},
		TotalCount: len(domains),
	}

	if len(domains) == 0 {
		return result
	}

	var wg sync.WaitGroup
	var mu sync.Mutex

	for _, domain := range domains {
		wg.Add(1)
		go func(d string) {
			defer wg.Done()

			certs, err := certwatch.CheckDomain(d, r.params)
			mu.Lock()
			defer mu.Unlock()

			if err != nil {
				result.Certs = append(result.Certs, certwatch.CertInfo{
					Domain:       d,
					IsValid:      false,
					ErrorMessage: err.Error(),
				})
				result.Summary.Critical++
				result.CritCount++
				return
			}

			for _, cert := range certs {
				status := certwatch.Classify(cert.DaysLeft, r.params.WarningDays, r.params.CriticalDays)
				switch status {
				case "CRITICAL":
					result.Summary.Critical++
					result.CritCount++
				case "WARNING":
					result.Summary.Warnings++
					result.WarnCount++
				case "OK":
					result.Summary.OK++
					result.OKCount++
				}
				result.Certs = append(result.Certs, cert)
			}
		}(domain)
	}

	wg.Wait()
	result.Summary.TotalChecks = len(domains)
	return result
}

// CheckSingle checks a single domain and returns its certificate info.
func (r *Runner) CheckSingle(domain string) (*certwatch.CertInfo, error) {
	certs, err := certwatch.CheckDomain(domain, r.params)
	if err != nil {
		return nil, fmt.Errorf("check failed for %s: %w", domain, err)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("no certificates found for %s", domain)
	}
	return &certs[0], nil
}
