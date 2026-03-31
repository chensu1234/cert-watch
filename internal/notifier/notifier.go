// Package notifier dispatches certificate expiry alerts through various channels.
package notifier

import (
	"fmt"
	"strings"

	"github.com/chensu1234/cert-watch/internal/config"
	"github.com/chensu1234/cert-watch/pkg/certwatch"
)

// Sender defines the interface for sending notifications.
type Sender interface {
	Send(result *certwatch.CheckResult) error
	Name() string
}

// Manager coordinates multiple notification backends.
type Manager struct {
	senders []Sender
}

// NewManager creates a Manager from the provided NotifierConfig.
func NewManager(cfg *config.NotifierConfig) *Manager {
	m := &Manager{}

	if !cfg.Enabled {
		return m
	}

	if cfg.Webhook.Enabled && cfg.Webhook.URL != "" {
		m.senders = append(m.senders, NewWebhookSender(cfg.Webhook))
	}
	if cfg.Slack.Enabled && cfg.Slack.WebhookURL != "" {
		m.senders = append(m.senders, NewSlackSender(cfg.Slack))
	}
	if cfg.Telegram.Enabled && cfg.Telegram.BotToken != "" && cfg.Telegram.ChatID != "" {
		m.senders = append(m.senders, NewTelegramSender(cfg.Telegram))
	}
	if cfg.Email.Enabled && cfg.Email.SMTPHost != "" {
		m.senders = append(m.senders, NewEmailSender(cfg.Email))
	}

	return m
}

// Send dispatches the check result to all configured channels.
func (m *Manager) Send(result *certwatch.CheckResult) error {
	if len(m.senders) == 0 {
		return nil
	}

	var errs []string
	for _, s := range m.senders {
		if err := s.Send(result); err != nil {
			errs = append(errs, fmt.Sprintf("[%s] %v", s.Name(), err))
		}
	}

	if len(errs) > 0 {
		return fmt.Errorf("notification errors: %s", strings.Join(errs, "; "))
	}
	return nil
}

// HasChannels returns true if at least one notification channel is configured.
func (m *Manager) HasChannels() bool {
	return len(m.senders) > 0
}
