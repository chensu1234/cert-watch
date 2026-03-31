package notifier

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/chensu1234/cert-watch/internal/config"
	"github.com/chensu1234/cert-watch/pkg/certwatch"
)

// SlackSender delivers certificate alerts to a Slack channel via Incoming Webhook.
type SlackSender struct {
	webhookURL string
	channel    string
	client     *http.Client
}

// NewSlackSender creates a new SlackSender from the given config.
func NewSlackSender(cfg config.SlackConfig) *SlackSender {
	return &SlackSender{
		webhookURL: cfg.WebhookURL,
		channel:    cfg.Channel,
		client: &http.Client{
			Timeout: 15 * time.Second,
		},
	}
}

// Name returns the sender identifier.
func (s *SlackSender) Name() string {
	return "slack"
}

// slackPayload builds the Slack webhook payload.
func (s *SlackSender) slackPayload(result *certwatch.CheckResult) map[string]interface{} {
	// Build attachment fields for problematic certificates
	var fields []map[string]interface{}
	for _, cert := range result.Certs {
		if cert.DaysLeft <= 7 || cert.ErrorMessage != "" {
			emoji := "🔴"
			if cert.DaysLeft > 7 {
				emoji = "🟡"
			}
			status := fmt.Sprintf("%s %d days", emoji, cert.DaysLeft)
			if cert.ErrorMessage != "" {
				status = "❌ " + cert.ErrorMessage
			}
			fields = append(fields, map[string]interface{}{
				"title": cert.Domain,
				"value": status,
				"short": true,
			})
		}
	}

	attachments := []map[string]interface{}{
		{
			"color":    s.colorForResult(result),
			"title":    "🔔 cert-watch Report",
			"text":     fmt.Sprintf("*%d* domains checked", result.TotalCount),
			"fields":   fields,
			"footer":   "cert-watch",
			"ts":       result.Summary.Timestamp.Unix(),
		},
	}

	payload := map[string]interface{}{
		"attachments": attachments,
	}

	if s.channel != "" {
		payload["channel"] = s.channel
	}

	return payload
}

func (s *SlackSender) colorForResult(result *certwatch.CheckResult) string {
	if result.CritCount > 0 {
		return "#FF0000" // Red
	}
	if result.WarnCount > 0 {
		return "#FFA500" // Orange
	}
	return "#36A64F" // Green
}

// Send posts the check result to the Slack webhook.
func (s *SlackSender) Send(result *certwatch.CheckResult) error {
	payload, err := json.Marshal(s.slackPayload(result))
	if err != nil {
		return fmt.Errorf("failed to marshal payload: %w", err)
	}

	resp, err := s.client.Post(s.webhookURL, "application/json", bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("slack webhook request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return fmt.Errorf("slack webhook returned status %d", resp.StatusCode)
	}

	return nil
}
