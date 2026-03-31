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

// WebhookSender sends notifications via a generic HTTP POST webhook.
type WebhookSender struct {
	url     string
	headers map[string]string
	client  *http.Client
}

// NewWebhookSender creates a new WebhookSender from the given config.
func NewWebhookSender(cfg config.WebhookConfig) *WebhookSender {
	return &WebhookSender{
		url:     cfg.URL,
		headers: cfg.Headers,
		client: &http.Client{
			Timeout: 15 * time.Second,
		},
	}
}

// Name returns the sender identifier.
func (s *WebhookSender) Name() string {
	return "webhook"
}

// payloadMessage builds a JSON payload for webhook delivery.
func (s *WebhookSender) payloadMessage(result *certwatch.CheckResult) map[string]interface{} {
	var alerts []map[string]interface{}
	for _, cert := range result.Certs {
		if cert.DaysLeft <= 0 || cert.ErrorMessage != "" {
			alerts = append(alerts, map[string]interface{}{
				"domain":      cert.Domain,
				"days_left":   cert.DaysLeft,
				"expired":     cert.DaysLeft <= 0,
				"error":       cert.ErrorMessage,
				"issuer":      cert.Issuer,
				"not_after":   cert.NotAfter.Format(time.RFC3339),
			})
		}
	}

	return map[string]interface{}{
		"text": fmt.Sprintf("🔔 cert-watch Report: %d domains checked, %d warnings, %d critical",
			result.TotalCount, result.WarnCount, result.CritCount),
		"alerts": alerts,
		"summary": map[string]interface{}{
			"total":    result.TotalCount,
			"ok":       result.OKCount,
			"warnings": result.WarnCount,
			"critical": result.CritCount,
			"time":     result.Summary.Timestamp.Format(time.RFC3339),
		},
	}
}

// Send posts the check result to the configured webhook URL.
func (s *WebhookSender) Send(result *certwatch.CheckResult) error {
	payload, err := json.Marshal(s.payloadMessage(result))
	if err != nil {
		return fmt.Errorf("failed to marshal payload: %w", err)
	}

	req, err := http.NewRequest(http.MethodPost, s.url, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json")
	for k, v := range s.headers {
		req.Header.Set(k, v)
	}

	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("webhook request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return fmt.Errorf("webhook returned status %d", resp.StatusCode)
	}

	return nil
}
