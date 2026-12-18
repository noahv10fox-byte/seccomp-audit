"""Tests for 0.3.0 features."""

from __future__ import annotations

import json

from seccomp_audit.audit import audit_profile


def test_v030_new_mount_api_and_pidfd_syscalls() -> None:
    data = {
        "defaultAction": "SCMP_ACT_ALLOW",
        "architectures": ["SCMP_ARCH_X86_64"],
        "syscalls": [
            {
                "names": ["fsopen", "pidfd_getfd", "kcmp", "mount_setattr"],
                "action": "SCMP_ACT_ALLOW",
            }
        ],
    }
    result = audit_profile(json.dumps(data), profile_name="demo.json")
    found = {(f.code, f.syscall) for f in result.findings}
    for name in ("fsopen", "pidfd_getfd", "kcmp", "mount_setattr"):
        assert ("dangerous-syscall", name) in found
