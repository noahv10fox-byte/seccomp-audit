"""Offline audit of seccomp JSON profiles (OCI / libseccomp layout)."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass
from typing import Any

VALID_ACTIONS = frozenset(
    {
        "SCMP_ACT_KILL",
        "SCMP_ACT_KILL_PROCESS",
        "SCMP_ACT_KILL_THREAD",
        "SCMP_ACT_TRAP",
        "SCMP_ACT_ERRNO",
        "SCMP_ACT_TRACE",
        "SCMP_ACT_LOG",
        "SCMP_ACT_ALLOW",
        "SCMP_ACT_NOTIFY",
    }
)
ALLOW_ACTIONS = frozenset({"SCMP_ACT_ALLOW", "SCMP_ACT_LOG", "SCMP_ACT_NOTIFY", "SCMP_ACT_TRACE"})
DENY_ACTIONS = VALID_ACTIONS - ALLOW_ACTIONS

DANGEROUS_SYSCALLS: dict[str, tuple[str, str]] = {
    "acct": ("medium", "can change process accounting"),
    "add_key": ("medium", "can add keys to the kernel keyring"),
    "bpf": ("high", "can load and run eBPF programs"),
    "chroot": ("medium", "can change the root directory"),
    "fsconfig": ("high", "can configure new kernel filesystems"),
    "fsmount": ("high", "can create new kernel mounts"),
    "fsopen": ("high", "can open filesystem contexts in the kernel"),
    "fspick": ("high", "can select existing kernel mounts"),
    "kcmp": ("medium", "can compare kernel resources of two processes"),
    "mount_setattr": ("high", "can change mount attributes"),
    "move_mount": ("high", "can move kernel mounts"),
    "name_to_handle_at": ("medium", "can obtain file handles for privileged opens"),
    "open_tree": ("high", "can clone kernel mount trees"),
    "pidfd_getfd": ("high", "can duplicate file descriptors of another process"),
    "clock_settime": ("medium", "can change the system clock"),
    "delete_module": ("high", "can unload kernel modules"),
    "finit_module": ("high", "can load a kernel module from a file descriptor"),
    "init_module": ("high", "can load a kernel module"),
    "io_uring_enter": ("high", "can submit io_uring operations"),
    "io_uring_register": ("high", "can register io_uring resources"),
    "io_uring_setup": ("high", "can create io_uring instances"),
    "kexec_file_load": ("high", "can boot another kernel from a file descriptor"),
    "kexec_load": ("high", "can boot another kernel"),
    "keyctl": ("medium", "can control kernel keyring entries"),
    "lookup_dcookie": ("medium", "can read kernel profiling data"),
    "mount": ("high", "can mount filesystems"),
    "open_by_handle_at": ("high", "can open files by handle across mounts"),
    "perf_event_open": ("high", "can read performance and kernel events"),
    "pivot_root": ("high", "can replace the root mount namespace"),
    "process_vm_readv": ("high", "can read memory of other processes"),
    "process_vm_writev": ("high", "can write memory of other processes"),
    "ptrace": ("high", "can trace and modify other processes"),
    "reboot": ("high", "can reboot or halt the system"),
    "request_key": ("medium", "can request keys from the kernel keyring"),
    "setdomainname": ("medium", "can change the kernel domain name"),
    "sethostname": ("medium", "can change the system host name"),
    "setns": ("high", "can join another namespace"),
    "settimeofday": ("medium", "can change the system time"),
    "socket": ("medium", "can open network sockets; restrict address families"),
    "swapoff": ("high", "can disable swap devices"),
    "swapon": ("high", "can enable swap devices"),
    "syslog": ("medium", "can read kernel logs and clear the ring buffer"),
    "umount2": ("high", "can unmount filesystems"),
    "unshare": ("medium", "can create new namespaces"),
    "userfaultfd": ("high", "can handle user-space page faults"),
    "uselib": ("medium", "loads an arbitrary shared library"),
}


class AuditError(ValueError):
    """Raised when a profile is not valid seccomp JSON."""


@dataclass(frozen=True)
class Finding:
    severity: str
    code: str
    message: str
    syscall: str | None = None


@dataclass(frozen=True)
class AuditResult:
    profile: str
    default_action: str
    architectures: tuple[str, ...]
    rule_count: int
    findings: tuple[Finding, ...]


@dataclass(frozen=True)
class _Rule:
    action: str
    names: tuple[str, ...]
    conditional: bool
    included_arches: tuple[str, ...] = ()
    excluded_arches: tuple[str, ...] = ()


def _object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise AuditError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _reject_constant(value: str) -> Any:
    raise AuditError(f"invalid JSON constant: {value}")


def _string_list(value: Any, field: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
        raise AuditError(f"{field} must be a list of non-empty strings")
    return tuple(value)


def _arch_conditions(block: dict[str, Any] | None, index: int, key: str) -> tuple[str, ...]:
    """Return the architecture list of an includes/excludes block."""

    if block is None or "arches" not in block:
        return ()
    return _string_list(block["arches"], f"syscalls[{index}].{key}.arches")


def _parse_profile(data: str) -> tuple[str, tuple[str, ...], list[_Rule]]:
    if data.startswith("\ufeff"):
        data = data[1:]
    try:
        raw = json.loads(
            data,
            object_pairs_hook=_object_pairs,
            parse_constant=_reject_constant,
        )
    except json.JSONDecodeError as exc:
        raise AuditError(f"invalid JSON: {exc.msg} at line {exc.lineno}") from exc
    if not isinstance(raw, dict):
        raise AuditError("profile must be a JSON object")

    default_action = raw.get("defaultAction")
    if not isinstance(default_action, str):
        raise AuditError("defaultAction must be a string")
    if default_action not in VALID_ACTIONS:
        raise AuditError(f"unknown defaultAction: {default_action}")

    architectures_raw = raw.get("architectures", [])
    architectures = _string_list(architectures_raw, "architectures")

    if "flags" in raw:
        _string_list(raw["flags"], "flags")

    syscalls_raw = raw.get("syscalls", [])
    if not isinstance(syscalls_raw, list):
        raise AuditError("syscalls must be a list")

    rules: list[_Rule] = []
    for index, entry in enumerate(syscalls_raw):
        if not isinstance(entry, dict):
            raise AuditError(f"syscalls[{index}] must be an object")
        action = entry.get("action")
        if not isinstance(action, str):
            raise AuditError(f"syscalls[{index}].action must be a string")
        if action not in VALID_ACTIONS:
            raise AuditError(f"syscalls[{index}].action is unknown: {action}")
        names = entry.get("names")
        if (
            not isinstance(names, list)
            or not names
            or not all(isinstance(name, str) and name for name in names)
        ):
            raise AuditError(f"syscalls[{index}].names must be a non-empty string list")
        args = entry.get("args", [])
        if not isinstance(args, list):
            raise AuditError(f"syscalls[{index}].args must be a list")
        for arg_index, arg in enumerate(args):
            if not isinstance(arg, dict):
                raise AuditError(f"syscalls[{index}].args[{arg_index}] must be an object")
        includes = entry.get("includes")
        excludes = entry.get("excludes")
        if includes is not None and not isinstance(includes, dict):
            raise AuditError(f"syscalls[{index}].includes must be an object")
        if excludes is not None and not isinstance(excludes, dict):
            raise AuditError(f"syscalls[{index}].excludes must be an object")
        included_arches = _arch_conditions(includes, index, "includes")
        excluded_arches = _arch_conditions(excludes, index, "excludes")
        conditional = bool(args) or bool(includes) or bool(excludes)
        rules.append(
            _Rule(
                action=action,
                names=tuple(names),
                conditional=conditional,
                included_arches=included_arches,
                excluded_arches=excluded_arches,
            )
        )
    return default_action, architectures, rules


def _rule_applies(rule: _Rule, architectures: tuple[str, ...]) -> bool:
    if not architectures:
        return True
    if rule.included_arches and not (set(architectures) & set(rule.included_arches)):
        return False
    return not (rule.excluded_arches and set(architectures) <= set(rule.excluded_arches))


def _syscall_finding(
    name: str,
    default_action: str,
    rules: list[_Rule],
    architectures: tuple[str, ...],
    severity: str,
    reason: str,
) -> Finding | None:
    matching = [rule for rule in rules if name in rule.names and _rule_applies(rule, architectures)]
    allow_rules = [rule for rule in matching if rule.action in ALLOW_ACTIONS]
    deny_rules = [rule for rule in matching if rule.action in DENY_ACTIONS]
    default_allows = default_action in ALLOW_ACTIONS

    if allow_rules:
        allowed = True
        conditional = any(rule.conditional for rule in allow_rules)
        mode = (
            "conditionally allowed by a rule with arguments or conditions"
            if conditional
            else "effectively allowed by an explicit allow rule"
        )
    elif default_allows:
        unconditional_deny = any(not rule.conditional for rule in deny_rules)
        allowed = not unconditional_deny
        conditional = (not unconditional_deny) and any(rule.conditional for rule in deny_rules)
        mode = (
            "still allowed because deny rules only apply conditionally"
            if conditional
            else f"effectively allowed by defaultAction {default_action}"
        )
    else:
        allowed = False
        mode = "blocked"

    if not allowed:
        return None
    return Finding(
        severity=severity,
        code="dangerous-syscall",
        syscall=name,
        message=f"{name} is {mode}; {reason}",
    )


def audit_profile(data: str, profile_name: str = "<input>") -> AuditResult:
    """Parse and audit a seccomp JSON profile."""

    default_action, architectures, rules = _parse_profile(data)
    findings: list[Finding] = []

    if default_action in ALLOW_ACTIONS:
        findings.append(
            Finding(
                severity="medium",
                code="default-allow",
                message=(
                    f"defaultAction is {default_action}; a deny-list profile is "
                    "harder to audit and easy to miss new syscalls"
                ),
            )
        )
    if not architectures and rules:
        findings.append(
            Finding(
                severity="low",
                code="missing-architectures",
                message=(
                    "architectures is empty; OCI runtimes require at least one "
                    "architecture, so the profile may not load"
                ),
            )
        )

    for index, rule in enumerate(rules):
        if len(set(rule.names)) != len(rule.names):
            duplicates = sorted({name for name in rule.names if rule.names.count(name) > 1})
            findings.append(
                Finding(
                    severity="low",
                    code="duplicate-syscall",
                    message=f"syscalls[{index}] repeats syscall names: {', '.join(duplicates)}",
                )
            )

    action_sets: dict[str, tuple[bool, bool]] = {}
    for rule in rules:
        if not _rule_applies(rule, architectures):
            continue
        is_allow = rule.action in ALLOW_ACTIONS
        for name in rule.names:
            has_allow, has_deny = action_sets.get(name, (False, False))
            action_sets[name] = (has_allow or is_allow, has_deny or not is_allow)
    for name in sorted(action_sets):
        has_allow, has_deny = action_sets[name]
        if has_allow and has_deny:
            findings.append(
                Finding(
                    severity="low",
                    code="conflicting-rule",
                    syscall=name,
                    message=(
                        f"{name} has both allow and deny rules; an explicit allow "
                        "rule wins in this audit, verify the runtime behavior"
                    ),
                )
            )

    for name in sorted(DANGEROUS_SYSCALLS):
        severity, reason = DANGEROUS_SYSCALLS[name]
        finding = _syscall_finding(
            name, default_action, rules, architectures, severity=severity, reason=reason
        )
        if finding is not None:
            findings.append(finding)

    return AuditResult(
        profile=profile_name,
        default_action=default_action,
        architectures=architectures,
        rule_count=len(rules),
        findings=tuple(findings),
    )


def result_to_dict(result: AuditResult) -> dict[str, Any]:
    counts = Counter(finding.severity for finding in result.findings)
    return {
        "profile": result.profile,
        "default_action": result.default_action,
        "architectures": list(result.architectures),
        "rule_count": result.rule_count,
        "finding_count": len(result.findings),
        "counts": {
            "high": counts.get("high", 0),
            "medium": counts.get("medium", 0),
            "low": counts.get("low", 0),
        },
        "findings": [
            {
                "severity": finding.severity,
                "code": finding.code,
                "syscall": finding.syscall,
                "message": finding.message,
            }
            for finding in result.findings
        ],
    }


def render_text(result: AuditResult) -> str:
    counts = Counter(finding.severity for finding in result.findings)
    lines = [
        f"profile: {result.profile}",
        f"default_action: {result.default_action}",
        "architectures: " + (", ".join(result.architectures) if result.architectures else "none"),
        f"rules: {result.rule_count}",
        f"findings: {len(result.findings)} "
        f"(high={counts.get('high', 0)}, medium={counts.get('medium', 0)}, "
        f"low={counts.get('low', 0)})",
    ]
    for finding in result.findings:
        lines.append(f"  [{finding.severity}] {finding.code}: {finding.message}")
    if result.findings:
        lines.append("result: review the findings above")
    else:
        lines.append("result: no seccomp profile issues found by these static checks")
    return "\n".join(lines)
