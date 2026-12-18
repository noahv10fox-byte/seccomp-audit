# Changelog

All notable changes to this project are documented in this file.

## [0.3.0] - 2026-12-17

### Added

- Added dangerous syscall coverage for the new mount API (`fsopen`, `fsmount`,
  `fsconfig`, `fspick`, `open_tree`, `move_mount`, `mount_setattr`), `kcmp`,
  `name_to_handle_at` and `pidfd_getfd`.
- Added SARIF 2.1.0 output, severity thresholds (`--fail-on`, `--min-severity`),
  JSON baselines (`--write-baseline`, `--baseline`) and `.auditignore`
  suppression (`--ignore`).
- Tests for the new checks and for the CI gate: SARIF structure, baselines,
  ignore rules, severity thresholds and error handling.

## [0.2.0] - 2026-12-17

### Added

- Architecture-scoped rule evaluation: `includes.arches` and
  `excludes.arches` are checked against the profile `architectures`.
- `conflicting-rule` and `duplicate-syscall` findings.
- `missing-architectures` finding for profiles with rules and no
  architectures.
- Multi-file and directory audits, UTF-8 BOM handling and combined JSON
  output.
- Strict JSON parsing: duplicate keys and `NaN`/`Infinity` constants are
  rejected; `flags`, `args` items and `includes.arches` are validated.

### Changed

- Errors are reported per file and the remaining inputs are still audited.
- Input is strict UTF-8; binary files are rejected.

### Tests

- Added tests for architecture scoping, conflicts, duplicates, corrupt JSON,
  BOM, `flags`/`args` validation, multi-file/directory runs, binary input and
  a 300-case random fuzz loop.

## [0.1.0] - 2026-12-16

### Added

- Static audit of OCI/libseccomp JSON profiles: schema validation, default
  allow detection and dangerous allowed syscall findings.
- Conditional rule detection for `args`, `includes` and `excludes`.
- Human-readable report, `--json` output, stdin (`-`) and `--strict` exit code.
- Tests, CI, tag-driven release workflow and MIT license.
