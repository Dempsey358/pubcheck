# Changelog

## Unreleased

- New `user-home-path` rule (pii, low): reports user names leaked through home folder paths such as `C:\Users\<name>\...`, `/home/<name>/...` and `/Users/<name>/...` in logs, configs and documents. Generic accounts (`Public`, `runner`, `ubuntu`, ...) and placeholders (`%USERNAME%`, `$USER`, `<name>`) are skipped.

## 0.1.0 — 2026-12-07

First release.

- Scans folders, zip/tar/gz archives (nested), Office (OOXML, legacy, OpenDocument), PDF and images
- 23 secret rules, 9 personal-information rules (Japanese phone, postal code, address, names, My Number, email, credit card) and 9 metadata rules (GPS, author, last modified by, company, comments, software, serial, encrypted)
- `--deny-list` for terms that must always be reported
- Text, JSON and SARIF 2.1.0 output; values masked by default
- Config file, inline `pubcheck:ignore`, baselines
- English and Japanese messages
