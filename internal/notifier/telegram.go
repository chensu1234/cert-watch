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

// TelegramSender delivers certificate alerts via the Telegram Bot API.
type TelegramSender struct {
	botToken string
	chatID   string
	client   *http.Client
}

// NewTelegramSender creates a new TelegramSender from the given config.
func NewTelegramSender(cfg config.TelegramConfig) *TelegramSender {
	return &TelegramSender{
		botToken: cfg.BotToken,
		chatID:   cfg.ChatID,
		client: &http.Client{
			Timeout: 15 * time.Second,
		},
	}
}

// Name returns the sender identifier.
func (s *TelegramSender) Name() string {
	return "telegram"
}

// formatMessage builds the Telegram message text.
func (s *TelegramSender) formatMessage(result *certwatch.CheckResult) string {
	var lines []string
	lines = append(lines, "🔔 *cert-watch Report*\n")
	lines = append(lines, fmt.Sprintf("✅ Total: %d | 🟡 Warnings: %d | 🔴 Critical: %d\n",
		result.TotalCount, result.WarnCount, result.CritCount))
	lines = append(lines, "─────────────────")

	for _, cert := range result.Certs {
		if cert.DaysLeft <= 0 || cert.ErrorMessage != "" {
			emoji := "🔴"
			if cert.DaysLeft > 7 {
				emoji = "🟡"
			}
			line := fmt.Sprintf("\n%s *%s*\n", emoji, cert.Domain)
			if cert.ErrorMessage != "" {
				line += fmt.Sprintf("   ❌ Error: %s\n", cert.ErrorMessage)
			} else {
				line += fmt.Sprintf("   ⏰ Expires: %s (%d days)\n", cert.NotAfter.Format("2006-01-02"), cert.DaysLeft)
				line += fmt.Sprintf("   🏢 Issuer: %s\n", cert.Issuer)
			}
			lines = append(lines, line)
		}
	}

	if result.WarnCount == 0 && result.CritCount == 0 {
		lines = append(lines, "\n✅ All certificates are healthy!")
	}

	return fmt.Sprintf("```\n%s\n```", joinNonEmpty(lines, ""))
}

func joinNonEmpty(parts []string, sep string) string {
	var result []string
	for _, p := range parts {
		if p != "" {
			result = append(result, p)
		}
	}
	if len(result) == 0 {
		return ""
	}
	if sep == "" {
		joined := result[0]
		for i := 1; i < len(result); i++ {
			joined += "\n" + result[i]
		}
		return joined
	}
	joined := result[0]
	for i := 1; i < len(result); i++ {
		joined += sep + result[i]
	}
	return joined
}

// telegramRequest builds the Telegram sendMessage API request payload.
type telegramRequest struct {
	ChatID string `json:"chat_id"`
	Text   string `json:"text"`
	ParseMode string `json:"parse_mode,omitempty"`
}

// Send delivers the check result to the configured Telegram chat.
func (s *TelegramSender) Send(result *certwatch.CheckResult) error {
	msg := map[string]interface{}{
		"chat_id":    s.chatID,
		"text":       s.formatMessage(result),
		"parse_mode": "Markdown",
	}

	payload, err := json.Marshal(msg)
	if err != nil {
		return fmt.Errorf("failed to marshal payload: %w", err)
	}

	url := fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", s.botToken)
	resp, err := s.client.Post(url, "application/json", bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("telegram request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return fmt.Errorf("telegram API returned status %d", resp.StatusCode)
	}

	return nil
}
