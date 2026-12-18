# seccomp-audit

[![CI](https://github.com/noahv10fox-byte/seccomp-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/noahv10fox-byte/seccomp-audit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

_Version: 0.3.0_

`seccomp-audit` reads OCI/libseccomp JSON profiles offline and reports risky
rules: deny-list `defaultAction`, dangerous allowed syscalls, conflicting or
duplicate rules, missing `architectures`, conditional rules and strict JSON
problems. It evaluates architecture-scoped `includes`/`excludes` so rules that
never apply to the profile's architectures are not reported.

## Installation

```sh
python -m pip install -e .
seccomp-audit --version
```

## Showcase

Input (`demo-seccomp.json`):

```json
{
  "defaultAction": "SCMP_ACT_ERRNO",
  "architectures": ["SCMP_ARCH_X86_64", "SCMP_ARCH_AARCH64"],
  "syscalls": [
    {"names": ["read", "write", "exit_group"], "action": "SCMP_ACT_ALLOW"},
    {"names": ["ptrace", "ptrace"], "action": "SCMP_ACT_ALLOW"},
    {"names": ["ptrace"], "action": "SCMP_ACT_KILL_PROCESS"},
    {"names": ["mount"], "action": "SCMP_ACT_ALLOW", "includes": {"arches": ["SCMP_ARCH_X86_64"]}},
    {"names": ["bpf"], "action": "SCMP_ACT_ALLOW", "includes": {"arches": ["SCMP_ARCH_S390X"]}}
  ]
}
```

Run:

```console
$ seccomp-audit demo-seccomp.json
profile: demo-seccomp.json
default_action: SCMP_ACT_ERRNO
architectures: SCMP_ARCH_X86_64, SCMP_ARCH_AARCH64
rules: 5
findings: 4 (high=2, medium=0, low=2)
  [low] duplicate-syscall: syscalls[1] repeats syscall names: ptrace
  [low] conflicting-rule: ptrace has both allow and deny rules; an explicit allow rule wins in this audit, verify the runtime behavior
  [high] dangerous-syscall: mount is conditionally allowed by a rule with arguments or conditions; can mount filesystems
  [high] dangerous-syscall: ptrace is effectively allowed by an explicit allow rule; can trace and modify other processes
result: review the findings above
```

Note that the `bpf` rule scoped to `SCMP_ARCH_S390X` is ignored because the
profile only lists x86-64 and AArch64.

Batch audit and CI gate:

```sh
seccomp-audit profiles/
seccomp-audit profile-a.json profile-b.json --json
seccomp-audit profile.json --strict
cat profile.json | seccomp-audit - --strict
```

- A directory is scanned recursively for `*.json` files; symlinks are skipped.
- `--strict` exits with 1 when there are findings, 0 when clean and 1 on read,
  parse or encoding errors.
- JSON output keeps the per-profile shape (`profile`, `default_action`,
  `architectures`, `rule_count`, `finding_count`, `counts`, `findings`) for a
  single input, and returns `file_count`, `finding_count`, `counts` and
  `files` for multiple inputs or a directory.
- Input is strict UTF-8 with an optional BOM; binary files are rejected.

## Checks

- **Default action**: `SCMP_ACT_ALLOW`, `SCMP_ACT_LOG`, `SCMP_ACT_NOTIFY` or
  `SCMP_ACT_TRACE` as `defaultAction` is reported as `medium` (`default-allow`,
  deny-list design).
- **Dangerous syscalls**: a fixed list (`ptrace`, `bpf`, `mount`, `kexec_load`,
  `init_module`, `setns`, `unshare`, `keyctl`, `socket`, `userfaultfd`,
  `io_uring_*` and others) is checked with this precedence:
  - An applicable explicit allow rule wins and makes the syscall allowed. A
    rule with `args`, `includes` or `excludes` is marked conditional.
  - With an allow default action, the syscall is allowed unless an applicable
    unconditional deny rule names it. Conditional deny rules still leave the
    syscall allowed.
  - With a deny default action and no allow rule, the syscall is blocked.
  Each finding is `high` or `medium` from a fixed mapping with a short reason.
- **Architecture scoping**: `includes.arches` and `excludes.arches` are
  evaluated against `architectures`. A rule whose included arches do not
  intersect the profile's architectures, or whose excluded arches cover all of
  them, is ignored. When `architectures` is empty, every rule applies.
- **Conflicts and duplicates**: a syscall with both allow and deny rules in
  applicable rules is `low` (`conflicting-rule`); a rule that repeats a name in
  `names` is `low` (`duplicate-syscall`).
- **Missing architectures**: a profile with rules and an empty `architectures`
  list is `low` (`missing-architectures`); OCI runtimes require at least one.
- **Schema and JSON**: invalid JSON, duplicate JSON object keys, `NaN`/
  `Infinity` constants, non-object syscall entries or args, bad `flags`,
  non-string/non-list `names`, unknown actions and unknown `defaultAction` are
  rejected with `AuditError`. Unknown extra fields are ignored.

## CI integration (0.3.0)

The audit can run as a CI gate:

```sh
# SARIF 2.1.0 for code scanning dashboards
seccomp-audit demo.json --format sarif > seccomp-audit.sarif

# Gate only on high findings, hide low findings from reports
seccomp-audit demo.json --fail-on high --min-severity medium

# Accept current findings, then fail only on new ones
seccomp-audit demo.json --write-baseline baseline.json
seccomp-audit demo.json --baseline baseline.json --fail-on medium

# Suppress accepted findings with a code and an optional path glob
printf 'weak-setting sysctl.d/*\n' > .auditignore
seccomp-audit demo.json --ignore .auditignore --fail-on high
```

`--fail-on` accepts `none`, `low`, `medium` or `high`; `--strict` still means
"fail on any finding". `--format` accepts `text`, `json` or `sarif`, and
`--json` remains an alias for JSON. Baseline files store stable fingerprints
built from the rule code and message, not line numbers. `.auditignore` lines
use `<code> [path-glob]` and `#` comments.

## Limits

- This is a static heuristic, not a seccomp runtime test. It does not load or
  apply the profile and cannot prove what the kernel accepts.
- Rule arguments (`args`) are not evaluated. A rule with `args` is treated as
  conditional and still reported as a path that allows the syscall.
  `includes`/`excludes` conditions other than `arches` (capabilities, kernel
  versions) are treated as conditions, not evaluated.
- The precedence rule (explicit allow wins; otherwise an unconditional deny
  blocks) is this tool's model. Real libseccomp behavior for overlapping rules
  depends on rule order and the runtime; verify conflicts with your runtime.
- The dangerous syscall list is short and generic. It does not know the
  workload, container runtime version or kernel version, so legitimate
  exceptions need human review.
- Only the OCI/libseccomp JSON shape (`defaultAction`, `architectures`,
  `flags`, `syscalls[]`) is parsed. BPF bytecode, systemd `SystemCallFilter=`
  and Docker default profile snippets embedded in other JSON are not handled;
  `listenerPath`, `comment` and other extra fields are ignored.
- Directory scans read every `*.json` file with no size limit.

- - Syscall filters are not evaluated; `args` conditions and `errnoRet` values are
  reported as profile data but not scored.

## Development

```sh
python -m ruff check .
python -m ruff format --check .
python -m mypy src
python -m pytest --cov --cov-fail-under=85
```

## License

MIT. See [LICENSE](LICENSE).
