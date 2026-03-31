# cert-watch

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Go Version](https://img.shields.io/badge/Go-1.21+-00ADD8.svg)](https://golang.org/)
[![Build Status](https://img.shields.io/badge/build-passing-brightgreen.svg)](#)
[![Latest Release](https://img.shields.io/badge/release-v1.0.0-blue.svg)](https://github.com/chensu1234/cert-watch/releases)

> 🔔 A lightweight, configurable SSL/TLS certificate expiration monitoring tool with beautiful CLI output and multi-channel notifications.

## Features

- **🔍 SSL/TLS Certificate Monitoring** — Check certificate expiration dates for any domain
- **📋 Batch Checking** — Monitor multiple domains simultaneously with configurable domains list
- **🎨 Beautiful CLI Output** — Color-coded table with clear status indicators
- **📄 YAML Configuration** — Simple and human-readable configuration file
- **🔔 Multi-Channel Notifications** — Webhook, Slack, Telegram, and Email alerts
- **⏱️ Customizable Thresholds** — Configurable warning (default 30 days) and critical (default 7 days) thresholds
- **📊 JSON Output** — Machine-readable output for integration with other tools
- **⚡ Fast & Concurrent** — Checks multiple domains in parallel

## Quick Start

### Installation

```bash
# Download the latest release for your platform
# macOS (Apple Silicon)
curl -L https://github.com/chensu1234/cert-watch/releases/latest/download/cert-watch-darwin-arm64 -o cert-watch
chmod +x cert-watch

# macOS (Intel)
curl -L https://github.com/chensu1234/cert-watch/releases/latest/download/cert-watch-darwin-amd64 -o cert-watch
chmod +x cert-watch

# Linux
curl -L https://github.com/chensu1234/cert-watch/releases/latest/download/cert-watch-linux-amd64 -o cert-watch
chmod +x cert-watch

# Move to PATH
sudo mv cert-watch /usr/local/bin/
```

### Build from Source

```bash
git clone https://github.com/chensu1234/cert-watch.git
cd cert-watch
go build -o cert-watch ./cmd/cert-watch
```

### Usage

#### Check a Single Domain

```bash
cert-watch -d example.com
```

#### Check Domains from Configuration

```bash
# Copy and edit the example config
cp config.yaml.example config.yaml
# Add your domains to config.yaml

# Run batch check
cert-watch -c config.yaml
```

#### List Configured Domains

```bash
cert-watch -l -c config.yaml
```

#### Send Notifications

```bash
cert-watch -c config.yaml -n
```

#### JSON Output

```bash
cert-watch -d example.com --json
```

## Configuration

### config.yaml

```yaml
# Global settings
check:
  # Days before expiration to start alerting
  warning_days: 30
  critical_days: 7
  # Timeout for each certificate check (seconds)
  timeout: 10

# Domains to monitor
domains:
  - example.com
  - www.example.com
  - api.example.com

# Notification settings
notifier:
  enabled: true
  
  # Webhook notification
  webhook:
    enabled: false
    url: "https://hooks.example.com/cert-watch"
    headers:
      Authorization: "Bearer your-token-here"
  
  # Slack notification
  slack:
    enabled: false
    webhook_url: "https://hooks.slack.com/services/YOUR/WEBHOOK/URL"
    channel: "#alerts"
  
  # Telegram notification
  telegram:
    enabled: false
    bot_token: "123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11"
    chat_id: "123456789"
  
  # Email notification
  email:
    enabled: false
    smtp_host: "smtp.example.com"
    smtp_port: 587
    smtp_user: "alerts@example.com"
    smtp_password: "your-password"
    from: "cert-watch@example.com"
    to:
      - "admin@example.com"
```

## Command-Line Options

| Short | Long       | Default      | Description                              |
|-------|------------|--------------|------------------------------------------|
| `-c`  | `--config` | `config.yaml`| Path to YAML configuration file          |
| `-d`  | `--domain`  |              | Check a single domain                   |
| `-l`  | `--list`    | `false`      | List configured domains and exit         |
| `-n`  | `--notify`  | `false`      | Send notifications to all channels       |
| `-q`  | `--quiet`   | `false`      | Suppress summary output                  |
|       | `--json`    | `false`      | Output results as JSON                  |
| `-v`  | `--version` | `false`      | Print version and exit                  |

## Exit Codes

| Code | Meaning                    |
|------|----------------------------|
| `0`  | All certificates healthy   |
| `1`  | One or more warnings      |
| `2`  | One or more critical      |

## Project Structure

```
cert-watch/
├── cmd/
│   └── cert-watch/
│       └── main.go           # CLI entry point
├── internal/
│   ├── checker/
│   │   └── checker.go        # Concurrent certificate checking
│   ├── config/
│   │   └── config.go         # YAML configuration loading
│   └── notifier/
│       ├── notifier.go       # Notification manager
│       ├── webhook.go        # Generic webhook sender
│       ├── slack.go          # Slack integration
│       ├── telegram.go       # Telegram Bot integration
│       └── email.go          # SMTP email sender
├── pkg/
│   └── certwatch/
│       └── cert.go           # Core certificate checking logic
├── config.yaml.example       # Example configuration file
├── CHANGELOG.md
├── LICENSE
├── README.md
└── go.mod
```

## License

MIT License — see [LICENSE](LICENSE) for details.
