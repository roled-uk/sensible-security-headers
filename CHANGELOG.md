# Changelog

All notable changes to this project are documented here, following the Keep a
Changelog format. Versions follow Semantic Versioning.

## [1.0.0] - 2026-12-18

### Added

- Configurable HSTS, X-Content-Type-Options, Referrer-Policy, X-Frame-Options and Permissions-Policy headers with defaults.
- Optional Cross-Origin-Opener-Policy and Content-Security-Policy, including report-only mode.
- A WordPress settings page with validation and a live header preview.
- A filter for the final header array and preservation of existing headers visible to PHP.
- A Site Health test for HSTS and HTTPS, and removal of saved settings on uninstall.
- Unit tests, coding standards checks and WordPress response checks in CI.

[1.0.0]: https://github.com/roled-uk/sensible-security-headers/releases/tag/v1.0.0
