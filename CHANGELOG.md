# Changelog

All notable changes to this project are documented in this file.

## [0.1.0] - 2026-12-16

### Added

- Static audit of OCI/libseccomp JSON profiles: schema validation, default
  allow detection and dangerous allowed syscall findings.
- Conditional rule detection for `args`, `includes` and `excludes`.
- Human-readable report, `--json` output, stdin (`-`) and `--strict` exit code.
- Tests for allow-list, deny-list, conditional rules and invalid profiles, CI,
  tag-driven release workflow and MIT license.
