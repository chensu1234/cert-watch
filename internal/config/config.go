// Package config handles loading and parsing of YAML configuration files.
package config

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

// Config represents the full application configuration.
type Config struct {
	Check    CheckConfig    `yaml:"check"`
	Domains  []string       `yaml:"domains"`
	Notifier NotifierConfig `yaml:"notifier"`
}

// CheckConfig contains certificate checking parameters.
type CheckConfig struct {
	WarningDays  int `yaml:"warning_days"`
	CriticalDays int `yaml:"critical_days"`
	Timeout      int `yaml:"timeout"`
}

// NotifierConfig aggregates all notification channel settings.
type NotifierConfig struct {
	Enabled bool           `yaml:"enabled"`
	Webhook WebhookConfig  `yaml:"webhook"`
	Slack   SlackConfig    `yaml:"slack"`
	Telegram TelegramConfig `yaml:"telegram"`
	Email   EmailConfig    `yaml:"email"`
}

// WebhookConfig holds settings for generic HTTP webhook notifications.
type WebhookConfig struct {
	Enabled bool              `yaml:"enabled"`
	URL     string            `yaml:"url"`
	Headers map[string]string `yaml:"headers"`
}

// SlackConfig holds settings for Slack incoming webhook notifications.
type SlackConfig struct {
	Enabled    bool   `yaml:"enabled"`
	WebhookURL string `yaml:"webhook_url"`
	Channel    string `yaml:"channel"`
}

// TelegramConfig holds settings for Telegram bot notifications.
type TelegramConfig struct {
	Enabled  bool   `yaml:"enabled"`
	BotToken string `yaml:"bot_token"`
	ChatID   string `yaml:"chat_id"`
}

// EmailConfig holds settings for SMTP email notifications.
type EmailConfig struct {
	Enabled    bool     `yaml:"enabled"`
	SMTPHost   string   `yaml:"smtp_host"`
	SMTPPort   int      `yaml:"smtp_port"`
	SMTPUser   string   `yaml:"smtp_user"`
	SMTPPassword string `yaml:"smtp_password"`
	From       string   `yaml:"from"`
	To         []string `yaml:"to"`
}

// DefaultConfig returns a Config with sensible default values.
func DefaultConfig() *Config {
	return &Config{
		Check: CheckConfig{
			WarningDays:  30,
			CriticalDays: 7,
			Timeout:      10,
		},
		Domains: []string{},
		Notifier: NotifierConfig{
			Enabled: true,
		},
	}
}

// Load reads a YAML configuration file and returns a parsed Config.
// Returns an error if the file cannot be read or parsed.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read config file: %w", err)
	}

	cfg := DefaultConfig()
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("failed to parse config: %w", err)
	}

	return cfg, nil
}
