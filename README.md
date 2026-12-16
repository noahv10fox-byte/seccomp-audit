# seccomp-audit

[![CI](https://github.com/noahv10fox-byte/seccomp-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/noahv10fox-byte/seccomp-audit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

_Version: 0.1.0_

`seccomp-audit` checks OCI/libseccomp JSON profiles offline. It reports
allow-by-default policies and dangerous syscalls that are still reachable, and
lists whether each one is allowed by the default action, by an explicit rule,
or only under rule conditions. It works as a local check or a CI gate.

## Installation

```sh
python -m pip install -e .
seccomp-audit --version
```

Development dependencies:

```sh
python -m pip install -e ".[dev]"
```

## Example

For this profile:

```json
{
  "defaultAction": "SCMP_ACT_ERRNO",
  "architectures": ["SCMP_ARCH_X86_64"],
  "syscalls": [
    {"names": ["read", "write", "exit_group"], "action": "SCMP_ACT_ALLOW"},
    {"names": ["ptrace"], "action": "SCMP_ACT_ALLOW"},
    {"names": ["mount"], "action": "SCMP_ACT_ALLOW",
     "args": [{"index": 0, "value": 0, "op": "SCMP_CMP_EQ"}]}
  ]
}
```

the command prints:

```text
$ seccomp-audit profile.json
profile: profile.json
default_action: SCMP_ACT_ERRNO
architectures: SCMP_ARCH_X86_64
rules: 3
findings: 2 (high=2, medium=0, low=0)
  [high] dangerous-syscall: mount is conditionally allowed by a rule with arguments or conditions; can mount filesystems
  [high] dangerous-syscall: ptrace is effectively allowed by an explicit allow rule; can trace and modify other processes
result: review the findings above
```

Use JSON and stdin:

```sh
seccomp-audit profile.json --json
seccomp-audit - < profile.json
seccomp-audit profile.json --strict
```

`--strict` exits with code 1 when there is at least one finding. Parse errors
and unreadable files exit with code 1. Without `--strict`, a valid profile
exits with code 0.

The JSON object has `profile`, `default_action`, `architectures`,
`rule_count`, `finding_count`, `counts` (`high`, `medium`, `low`) and
`findings` entries with `severity`, `code`, `syscall` and `message`.

## Checks

- **Profile schema**: valid JSON object, known `defaultAction`, list of
  architectures, list of syscall rules with `names`, known `action`, and
  optional `args`, `includes` and `excludes` of the expected type.
- **Default allow**: `SCMP_ACT_ALLOW`, `SCMP_ACT_LOG`, `SCMP_ACT_NOTIFY` and
  `SCMP_ACT_TRACE` default actions are reported as `default-allow` (`medium`),
  because a deny-list is harder to audit than an allow-list.
- **Dangerous syscalls**: a fixed list of risky syscalls (`ptrace`, `bpf`,
  `mount`, `kexec_load`, `init_module`, `setns`, `keyctl`, `socket`, and
  others) is checked against the profile:
  - With a deny default action, a syscall is flagged when an allow rule
    (allow, log, notify or trace action) names it.
  - With an allow default action, a syscall is flagged unless an unconditional
    deny rule names it. A deny rule with arguments or conditions does not make
    the syscall fully blocked.
  - A matching rule with `args`, `includes` or `excludes` marks the finding as
    conditional.
- Each finding is `high` or `medium` from a fixed mapping and includes a short
  reason.

## Limits

- This is a static heuristic, not a seccomp runtime test. It does not load or
  apply the profile, and it cannot prove what the kernel accepts.
- Rule arguments are not evaluated. A rule with `args` is treated as
  conditional and still reported as a path that allows the syscall.
- `includes` and `excludes` blocks are only checked for object type and
  treated as conditions; their architecture conditions are not evaluated.
- Conflicting allow/deny rules for the same syscall are evaluated with a simple
  precedence rule: an explicit allow rule wins; otherwise an unconditional
  deny rule blocks. The real libseccomp behavior for duplicate or overlapping
  rules depends on how the profile was generated.
- The dangerous syscall list is short and generic. It does not know the
  workload, container runtime version or kernel version, so valid exceptions
  need human review.
- The tool accepts the OCI/libseccomp JSON shape (`defaultAction`,
  `architectures`, `syscalls[].names/action/args/includes/excludes`). Other
  policy formats such as BPF bytecode or systemd seccomp directives are not
  parsed.
- `parent` or other extra fields are ignored.

## Development

```sh
python -m ruff check .
python -m ruff format --check .
python -m mypy src
python -m pytest --cov --cov-fail-under=85
```

## License

MIT. See [LICENSE](LICENSE).
