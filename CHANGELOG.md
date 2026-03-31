# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-03-31

### Added
- Core SSL/TLS certificate checking functionality
- Concurrent domain checking for batch operations
- Beautiful CLI table output with color-coded status indicators
- YAML configuration file support (`config.yaml`)
- Multiple notification channels:
  - Generic Webhook (HTTP POST)
  - Slack Incoming Webhook
  - Telegram Bot API
  - SMTP Email
- Configurable warning (default: 30 days) and critical (default: 7 days) thresholds
- JSON output mode for machine-readable results (`--json` flag)
- Single domain check mode (`-d <domain>`)
- Domain listing mode (`-l` flag)
- Notification dispatch on demand (`-n` flag)
- Graceful error handling for connection failures and invalid certificates
- MIT License

### Features
- Timeout control per certificate check (configurable)
- Support for certificate chains (shows all certs in the chain)
- Issuer and subject information in output
- Days-until-expiry countdown
- Exit codes reflecting certificate health status
