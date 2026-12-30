# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

First version (0.1.0), for macOS.

### Added

- App (Guardia) and command line (`guardia`), in Italian and English.
- Checks: permissions of `.env` files and SSH private keys, unusual LaunchAgents and
  LaunchDaemons, FileVault, firewall, Gatekeeper, System Integrity Protection,
  automatic updates.
- Fixes with preview, explicit approval, verification and undo: file permissions and
  LaunchAgents of the current user.
- JSON output for `scan` and `history`, and a separate exit code (3) for a check that
  found nothing but is incomplete.
- `packaging/build-app.sh`, which builds the app and collects the licenses of
  everything it includes.
