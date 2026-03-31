package notifier

import (
	"fmt"
	"net/smtp"
	"strings"
	"time"

	"github.com/chensu1234/cert-watch/internal/config"
	"github.com/chensu1234/cert-watch/pkg/certwatch"
)

// EmailSender sends certificate alerts via SMTP.
type EmailSender struct {
	cfg     config.EmailConfig
}

// NewEmailSender creates a new EmailSender from the given config.
func NewEmailSender(cfg config.EmailConfig) *EmailSender {
	return &EmailSender{cfg: cfg}
}

// Name returns the sender identifier.
func (s *EmailSender) Name() string {
	return "email"
}

// buildBody constructs the plain-text email body.
func (s *EmailSender) buildBody(result *certwatch.CheckResult) string {
	var lines []string
	lines = append(lines, "cert-watch Certificate Report")
	lines = append(lines, strings.Repeat("=", 40))
	lines = append(lines, "")
	lines = append(lines, fmt.Sprintf("Timestamp : %s", result.Summary.Timestamp.Format(time.RFC1123Z)))
	lines = append(lines, fmt.Sprintf("Total     : %d", result.TotalCount))
	lines = append(lines, fmt.Sprintf("OK        : %d", result.OKCount))
	lines = append(lines, fmt.Sprintf("Warnings  : %d", result.WarnCount))
	lines = append(lines, fmt.Sprintf("Critical  : %d", result.CritCount))
	lines = append(lines, "")

	if result.WarnCount > 0 || result.CritCount > 0 {
		lines = append(lines, "────────────────────────────────────────")
		lines = append(lines, "ALERTS")
		lines = append(lines, "────────────────────────────────────────")
		for _, cert := range result.Certs {
			if cert.DaysLeft <= 0 || cert.ErrorMessage != "" {
				status := "CRITICAL"
				if cert.DaysLeft > 7 {
					status = "WARNING"
				}
				lines = append(lines, "")
				lines = append(lines, fmt.Sprintf("[%s] %s", status, cert.Domain))
				if cert.ErrorMessage != "" {
					lines = append(lines, fmt.Sprintf("  Error: %s", cert.ErrorMessage))
				} else {
					lines = append(lines, fmt.Sprintf("  Expires : %s", cert.NotAfter.Format("2006-01-02 15:04 MST")))
					lines = append(lines, fmt.Sprintf("  Days Left: %d", cert.DaysLeft))
					lines = append(lines, fmt.Sprintf("  Issuer   : %s", cert.Issuer))
				}
			}
		}
	} else {
		lines = append(lines, "All certificates are healthy. No alerts.")
	}

	return strings.Join(lines, "\n")
}

// buildSubject returns an appropriate email subject based on result severity.
func (s *EmailSender) buildSubject(result *certwatch.CheckResult) string {
	if result.CritCount > 0 {
		return fmt.Sprintf("[CRITICAL] cert-watch: %d certificate(s) expiring soon!", result.CritCount)
	}
	if result.WarnCount > 0 {
		return fmt.Sprintf("[WARNING] cert-watch: %d certificate(s) need attention", result.WarnCount)
	}
	return "cert-watch: All certificates healthy"
}

// Send dispatches the check result as an email.
func (s *EmailSender) Send(result *certwatch.CheckResult) error {
	subject := s.buildSubject(result)
	body := s.buildBody(result)

	msg := fmtLines(
		"From: %s\r\n",
		"To: %s\r\n",
		"Subject: %s\r\n",
		"MIME-Version: 1.0\r\n",
		"Content-Type: text/plain; charset=\"utf-8\"\r\n",
		"\r\n",
		"%s",
		s.cfg.From,
		strings.Join(s.cfg.To, ", "),
		subject,
		body,
	)

	addr := fmt.Sprintf("%s:%d", s.cfg.SMTPHost, s.cfg.SMTPPort)
	auth := smtp.PlainAuth("", s.cfg.SMTPUser, s.cfg.SMTPPassword, s.cfg.SMTPHost)

	if err := smtp.SendMail(addr, auth, s.cfg.From, s.cfg.To, []byte(msg)); err != nil {
		return fmt.Errorf("failed to send email: %w", err)
	}

	return nil
}

func fmtLines(template string, args ...interface{}) string {
	return fmt.Sprintf(template, args...)
}
