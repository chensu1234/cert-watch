package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/chensu1234/cert-watch/internal/checker"
	"github.com/chensu1234/cert-watch/internal/config"
	"github.com/chensu1234/cert-watch/internal/notifier"
	"github.com/chensu1234/cert-watch/pkg/certwatch"
)

const version = "1.0.0"

var (
	flagConfig   string
	flagDomain   string
	flagList     bool
	flagNotify   bool
	flagQuiet    bool
	flagJSON     bool
	flagVersion  bool
)

func init() {
	flag.StringVar(&flagConfig, "c", "config.yaml", "Path to YAML configuration file")
	flag.StringVar(&flagConfig, "config", "config.yaml", "Path to YAML configuration file")
	flag.StringVar(&flagDomain, "d", "", "Check a single domain")
	flag.BoolVar(&flagList, "l", false, "List configured domains and exit")
	flag.BoolVar(&flagNotify, "n", false, "Send notifications for all configured channels")
	flag.BoolVar(&flagQuiet, "q", false, "Suppress summary output")
	flag.BoolVar(&flagJSON, "json", false, "Output results as JSON")
	flag.BoolVar(&flagVersion, "v", false, "Print version and exit")
	flag.BoolVar(&flagVersion, "version", false, "Print version and exit")
}

func main() {
	flag.Parse()

	if flagVersion {
		fmt.Printf("cert-watch v%s\n", version)
		os.Exit(0)
	}

	cfg, err := loadConfig(flagConfig)
	if err != nil {
		if os.IsNotExist(err) && flagDomain != "" {
			// Allow single-domain check without a config file
			cfg = config.DefaultConfig()
		} else {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	}

	runner := checker.NewRunner(&cfg.Check)

	// List mode: just show configured domains
	if flagList {
		listDomains(cfg.Domains)
		os.Exit(0)
	}

	var result *certwatch.CheckResult

	if flagDomain != "" {
		// Single domain check
		result = runner.CheckAll([]string{flagDomain})
	} else {
		// Batch check from config
		if len(cfg.Domains) == 0 {
			fmt.Println("No domains configured. Use -d <domain> or add domains to config.yaml")
			os.Exit(1)
		}
		result = runner.CheckAll(cfg.Domains)
	}

	// Output
	if flagJSON {
		printJSON(result)
	} else {
		printTable(result)
	}

	// Notifications
	if flagNotify && !flagQuiet {
		mgr := notifier.NewManager(&cfg.Notifier)
		if mgr.HasChannels() {
			if err := mgr.Send(result); err != nil {
				fmt.Fprintf(os.Stderr, "Notification error: %v\n", err)
			} else {
				fmt.Println("\n✓ Notifications sent successfully")
			}
		}
	}

	// Exit code reflects certificate health
	if result.CritCount > 0 {
		os.Exit(2) // Critical
	}
	if result.WarnCount > 0 {
		os.Exit(1) // Warning
	}
	os.Exit(0)
}

// loadConfig attempts to load config, returning a default if the file doesn't exist.
func loadConfig(path string) (*config.Config, error) {
	cfg, err := config.Load(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, err
		}
		return nil, err
	}
	return cfg, nil
}

// listDomains prints the configured domain list.
func listDomains(domains []string) {
	if len(domains) == 0 {
		fmt.Println("No domains configured in config.yaml")
		return
	}
	fmt.Printf("Configured domains (%d):\n", len(domains))
	for _, d := range domains {
		fmt.Printf("  • %s\n", d)
	}
}

// printTable renders a human-readable table of results.
func printTable(result *certwatch.CheckResult) {
	now := time.Now()
	padding := 3
	colDomain := 40
	colIssuer := 30
	colExpiry := 12
	colDays := 6
	colStatus := 10

	header := formatRow(
		[]string{"DOMAIN", "ISSUER", "EXPIRES", "DAYS", "STATUS"},
		[]int{colDomain, colIssuer, colExpiry, colDays, colStatus},
		padding,
		true,
	)
	separator := strings.Repeat("─", colDomain+colIssuer+colExpiry+colDays+colStatus+padding*5+4)

	fmt.Println()
	fmt.Println("  🔔 cert-watch  |  Certificate Status Report")
	fmt.Printf("  ⏰ %s\n", now.Format("2006-01-02 15:04:05 MST"))
	fmt.Println("  " + separator)
	fmt.Print(header)
	fmt.Println("  " + separator)

	// Sort: critical first, then warning, then OK
	sorted := make([]certwatch.CertInfo, len(result.Certs))
	copy(sorted, result.Certs)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].DaysLeft < sorted[j].DaysLeft
	})

	for _, cert := range sorted {
		status := certwatch.Classify(cert.DaysLeft, 30, 7)
		statusColor := colorFor(status)
		daysStr := fmt.Sprintf("%d", cert.DaysLeft)
		if cert.ErrorMessage != "" {
			daysStr = "ERR"
			status = "ERROR"
			statusColor = colorFor("ERROR")
		}

		expiryStr := cert.NotAfter.Format("2006-01-02")
		if !cert.IsValid {
			expiryStr = "INVALID"
		}

		issuer := cert.Issuer
		if len(issuer) > colIssuer {
			issuer = issuer[:colIssuer-3] + "..."
		}

		row := formatRow(
			[]string{cert.Domain, issuer, expiryStr, daysStr, status},
			[]int{colDomain, colIssuer, colExpiry, colDays, colStatus},
			padding,
			false,
		)
		// Simple color tags for status
		fmt.Printf("%s %s %s\n", row, statusColor, "\033[0m")
	}

	fmt.Println("  " + separator)

	// Summary
	summary := fmt.Sprintf("  Summary: %d total | %d OK | %d warnings | %d critical",
		result.TotalCount, result.OKCount, result.WarnCount, result.CritCount)
	if result.CritCount > 0 {
		fmt.Printf("\033[0;31m%s\033[0m\n", summary)
	} else if result.WarnCount > 0 {
		fmt.Printf("\033[0;33m%s\033[0m\n", summary)
	} else {
		fmt.Printf("\033[0;32m%s\033[0m\n", summary)
	}
	fmt.Println()
}

func formatRow(cols []string, widths []int, pad int, header bool) string {
	var parts []string
	for i := 0; i < len(cols); i++ {
		if i >= len(widths) {
			break
		}
		cell := cols[i]
		if len(cell) > widths[i] {
			cell = cell[:widths[i]-1] + "…"
		}
		parts = append(parts, fmt.Sprintf("%-*s", widths[i], cell))
	}
	joined := strings.Join(parts, strings.Repeat(" ", pad))
	if header {
		return "  " + joined
	}
	return "  " + joined
}

func colorFor(status string) string {
	switch status {
	case "CRITICAL":
		return "\033[0;31m" // Red
	case "WARNING":
		return "\033[0;33m" // Yellow
	case "ERROR":
		return "\033[0;35m" // Magenta
	default:
		return "\033[0;32m" // Green
	}
}

// printJSON outputs results as machine-readable JSON to stdout.
func printJSON(result *certwatch.CheckResult) {
	type certOutput struct {
		Domain    string `json:"domain"`
		Issuer    string `json:"issuer"`
		Subject   string `json:"subject"`
		NotBefore string `json:"not_before"`
		NotAfter  string `json:"not_after"`
		DaysLeft  int    `json:"days_left"`
		IsValid   bool   `json:"is_valid"`
		Status    string `json:"status"`
		Error     string `json:"error,omitempty"`
	}

	type jsonOutput struct {
		GeneratedAt string       `json:"generated_at"`
		Summary     struct {
			Total    int `json:"total"`
			OK       int `json:"ok"`
			Warnings int `json:"warnings"`
			Critical int `json:"critical"`
		} `json:"summary"`
		Certs []certOutput `json:"certs"`
	}

	out := jsonOutput{
		GeneratedAt: result.Summary.Timestamp.Format(time.RFC3339),
	}
	out.Summary.Total = result.TotalCount
	out.Summary.OK = result.OKCount
	out.Summary.Warnings = result.WarnCount
	out.Summary.Critical = result.CritCount

	for _, cert := range result.Certs {
		status := certwatch.Classify(cert.DaysLeft, 30, 7)
		if cert.ErrorMessage != "" {
			status = "ERROR"
		}
		c := certOutput{
			Domain:    cert.Domain,
			Issuer:    cert.Issuer,
			Subject:   cert.Subject,
			NotBefore: cert.NotBefore.Format(time.RFC3339),
			NotAfter:  cert.NotAfter.Format(time.RFC3339),
			DaysLeft:  cert.DaysLeft,
			IsValid:   cert.IsValid,
			Status:    status,
			Error:     cert.ErrorMessage,
		}
		out.Certs = append(out.Certs, c)
	}

	_ = json.NewEncoder(os.Stdout).Encode(out)
}
