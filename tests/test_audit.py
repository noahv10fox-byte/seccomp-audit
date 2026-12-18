from __future__ import annotations

import io
import json
import sys

import pytest

from seccomp_audit.audit import (
    AuditError,
    audit_profile,
    render_text,
    result_to_dict,
)
from seccomp_audit.cli import main


def _profile(default: str, rules: list[dict[str, object]], **extra: object) -> str:
    data: dict[str, object] = {"defaultAction": default, "syscalls": rules}
    data.update(extra)
    return json.dumps(data)


def test_default_allow_flags_default_and_dangerous_syscalls() -> None:
    result = audit_profile(
        _profile(
            "SCMP_ACT_ALLOW",
            [{"names": ["read", "write"], "action": "SCMP_ACT_ALLOW"}],
            architectures=["SCMP_ARCH_X86_64", "SCMP_ARCH_AARCH64"],
        ),
        "permissive.json",
    )
    assert result.profile == "permissive.json"
    assert result.default_action == "SCMP_ACT_ALLOW"
    assert result.architectures == ("SCMP_ARCH_X86_64", "SCMP_ARCH_AARCH64")
    assert result.rule_count == 1
    default_finding = result.findings[0]
    assert default_finding.code == "default-allow"
    assert default_finding.severity == "medium"
    assert "deny-list" in default_finding.message
    by_name = {f.syscall: f for f in result.findings if f.syscall is not None}
    assert "ptrace" in by_name
    assert by_name["ptrace"].severity == "high"
    assert "effectively allowed by defaultAction SCMP_ACT_ALLOW" in by_name["ptrace"].message
    assert by_name["socket"].severity == "medium"
    assert "mount" in by_name
    assert "read" not in by_name


def test_allowlist_default_is_clean() -> None:
    result = audit_profile(
        _profile(
            "SCMP_ACT_ERRNO",
            [
                {"names": ["read", "write", "exit_group"], "action": "SCMP_ACT_ALLOW"},
                {"names": ["ptrace", "bpf"], "action": "SCMP_ACT_ERRNO"},
            ],
            architectures=["SCMP_ARCH_X86_64"],
        ),
        "strict.json",
    )
    assert result.findings == ()
    assert result.architectures == ("SCMP_ARCH_X86_64",)
    text = render_text(result)
    assert "architectures: SCMP_ARCH_X86_64" in text
    assert "findings: 0 (high=0, medium=0, low=0)" in text
    assert "result: no seccomp profile issues found by these static checks" in text
    no_arch = audit_profile(
        _profile(
            "SCMP_ACT_ERRNO",
            [{"names": ["read"], "action": "SCMP_ACT_ALLOW"}],
        )
    )
    assert [(f.code, f.severity) for f in no_arch.findings] == [("missing-architectures", "low")]


def test_explicit_allow_rule_with_args_is_conditional() -> None:
    result = audit_profile(
        _profile(
            "SCMP_ACT_ERRNO",
            [
                {
                    "names": ["ptrace"],
                    "action": "SCMP_ACT_ALLOW",
                    "args": [{"index": 0, "value": 0, "op": "SCMP_CMP_EQ"}],
                }
            ],
            architectures=["SCMP_ARCH_X86_64"],
        )
    )
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.syscall == "ptrace"
    assert finding.severity == "high"
    assert "conditionally allowed" in finding.message


def test_default_allow_with_deny_rules() -> None:
    result = audit_profile(
        _profile(
            "SCMP_ACT_ALLOW",
            [
                {"names": ["ptrace", "bpf"], "action": "SCMP_ACT_KILL_PROCESS"},
                {
                    "names": ["mount"],
                    "action": "SCMP_ACT_ERRNO",
                    "args": [{"index": 0, "value": 0, "op": "SCMP_CMP_EQ"}],
                },
            ],
        )
    )
    syscalls = {f.syscall for f in result.findings if f.syscall is not None}
    assert "ptrace" not in syscalls
    assert "bpf" not in syscalls
    assert "mount" in syscalls
    mount = next(f for f in result.findings if f.syscall == "mount")
    assert "deny rules only apply conditionally" in mount.message
    assert any(f.code == "default-allow" for f in result.findings)


def test_log_default_and_rule_with_condition_metadata() -> None:
    profile = _profile(
        "SCMP_ACT_LOG",
        [
            {
                "names": ["setns"],
                "action": "SCMP_ACT_ALLOW",
                "includes": {"arches": ["x86_64"]},
            }
        ],
    )
    result = audit_profile(profile)
    setns = next(f for f in result.findings if f.syscall == "setns")
    assert "conditionally allowed" in setns.message
    assert result.findings[0].code == "default-allow"
    assert "SCMP_ACT_LOG" in result.findings[0].message


def test_trace_default_is_treated_as_allow() -> None:
    result = audit_profile(_profile("SCMP_ACT_TRACE", []))
    assert result.findings[0].code == "default-allow"
    assert any(f.syscall == "ptrace" for f in result.findings)


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        ("{not json", "invalid JSON"),
        ("[]", "JSON object"),
        (json.dumps({}), "defaultAction must be a string"),
        (json.dumps({"defaultAction": "ALLOW"}), "unknown defaultAction"),
        (
            json.dumps({"defaultAction": "SCMP_ACT_ALLOW", "architectures": "x86"}),
            "architectures",
        ),
        (
            json.dumps({"defaultAction": "SCMP_ACT_ALLOW", "syscalls": {}}),
            "syscalls must be a list",
        ),
        (
            json.dumps({"defaultAction": "SCMP_ACT_ALLOW", "syscalls": ["bad"]}),
            "must be an object",
        ),
        (
            json.dumps(
                {
                    "defaultAction": "SCMP_ACT_ALLOW",
                    "syscalls": [{"names": ["read"], "action": 4}],
                }
            ),
            "action must be a string",
        ),
        (
            json.dumps(
                {
                    "defaultAction": "SCMP_ACT_ALLOW",
                    "syscalls": [{"names": ["read"], "action": "BAD"}],
                }
            ),
            "action is unknown",
        ),
        (
            json.dumps(
                {
                    "defaultAction": "SCMP_ACT_ALLOW",
                    "syscalls": [{"names": [], "action": "SCMP_ACT_ALLOW"}],
                }
            ),
            "non-empty string list",
        ),
        (
            json.dumps(
                {
                    "defaultAction": "SCMP_ACT_ALLOW",
                    "syscalls": [{"names": ["read"], "action": "SCMP_ACT_ALLOW", "args": {}}],
                }
            ),
            "args must be a list",
        ),
        (
            json.dumps(
                {
                    "defaultAction": "SCMP_ACT_ALLOW",
                    "syscalls": [{"names": ["read"], "action": "SCMP_ACT_ALLOW", "includes": []}],
                }
            ),
            "includes must be an object",
        ),
        (
            json.dumps(
                {
                    "defaultAction": "SCMP_ACT_ALLOW",
                    "syscalls": [{"names": ["read"], "action": "SCMP_ACT_ALLOW", "excludes": []}],
                }
            ),
            "excludes must be an object",
        ),
    ],
)
def test_invalid_profiles(payload: str, message: str) -> None:
    with pytest.raises(AuditError, match=message):
        audit_profile(payload)


def test_render_and_dict_with_findings() -> None:
    result = audit_profile(
        _profile(
            "SCMP_ACT_ERRNO",
            [{"names": ["ptrace"], "action": "SCMP_ACT_ALLOW"}],
            architectures=["SCMP_ARCH_X86_64"],
        ),
        "one.json",
    )
    text = render_text(result)
    assert "profile: one.json" in text
    assert "default_action: SCMP_ACT_ERRNO" in text
    assert "rules: 1" in text
    assert "findings: 1 (high=1, medium=0, low=0)" in text
    assert "  [high] dangerous-syscall: ptrace is effectively allowed" in text
    assert "result: review the findings above" in text
    data = result_to_dict(result)
    assert data["profile"] == "one.json"
    assert data["architectures"] == ["SCMP_ARCH_X86_64"]
    assert data["rule_count"] == 1
    assert data["finding_count"] == 1
    assert data["counts"] == {"high": 1, "medium": 0, "low": 0}
    assert data["findings"][0]["syscall"] == "ptrace"
    assert data["findings"][0]["code"] == "dangerous-syscall"


def test_cli_file_json_strict_stdin_and_errors(
    tmp_path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    bad_profile = tmp_path / "bad.json"
    bad_profile.write_text(
        _profile(
            "SCMP_ACT_ERRNO",
            [{"names": ["ptrace"], "action": "SCMP_ACT_ALLOW"}],
            architectures=["SCMP_ARCH_X86_64"],
        ),
        encoding="utf-8",
    )
    good_profile = tmp_path / "good.json"
    good_profile.write_text(
        _profile("SCMP_ACT_ERRNO", [], architectures=["SCMP_ARCH_X86_64"]), encoding="utf-8"
    )

    assert main([str(bad_profile)]) == 0
    out = capsys.readouterr().out
    assert "profile: " in out
    assert "[high] dangerous-syscall: ptrace" in out
    assert main([str(bad_profile), "--strict"]) == 1
    assert "[high] dangerous-syscall: ptrace" in capsys.readouterr().out
    assert main([str(good_profile), "--strict"]) == 0
    assert "findings: 0" in capsys.readouterr().out

    assert main([str(bad_profile), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["finding_count"] == 1

    monkeypatch.setattr(sys, "stdin", io.StringIO(_profile("SCMP_ACT_ALLOW", [])))
    assert main(["-", "--json"]) == 0
    stdin_data = json.loads(capsys.readouterr().out)
    assert stdin_data["profile"] == "-"

    invalid = tmp_path / "invalid.json"
    invalid.write_text("{", encoding="utf-8")
    assert main([str(invalid)]) == 1
    assert "invalid JSON" in capsys.readouterr().err

    assert main([str(tmp_path / "missing.json")]) == 1
    assert "cannot read" in capsys.readouterr().err

    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == "seccomp-audit 0.3.0"


def test_architecture_scoped_rules_are_evaluated() -> None:
    matching = _profile(
        "SCMP_ACT_ERRNO",
        [
            {
                "names": ["ptrace"],
                "action": "SCMP_ACT_ALLOW",
                "includes": {"arches": ["SCMP_ARCH_X86_64"]},
            }
        ],
        architectures=["SCMP_ARCH_X86_64", "SCMP_ARCH_AARCH64"],
    )
    result = audit_profile(matching)
    assert any(f.syscall == "ptrace" and f.code == "dangerous-syscall" for f in result.findings)

    disjoint = _profile(
        "SCMP_ACT_ERRNO",
        [
            {
                "names": ["ptrace"],
                "action": "SCMP_ACT_ALLOW",
                "includes": {"arches": ["SCMP_ARCH_X86_64"]},
            }
        ],
        architectures=["SCMP_ARCH_AARCH64"],
    )
    result = audit_profile(disjoint)
    assert result.findings == ()

    excluded = _profile(
        "SCMP_ACT_ERRNO",
        [
            {
                "names": ["ptrace"],
                "action": "SCMP_ACT_ALLOW",
                "excludes": {"arches": ["SCMP_ARCH_X86_64", "SCMP_ARCH_AARCH64"]},
            }
        ],
        architectures=["SCMP_ARCH_X86_64"],
    )
    assert audit_profile(excluded).findings == ()

    partial_exclude = _profile(
        "SCMP_ACT_ERRNO",
        [
            {
                "names": ["ptrace"],
                "action": "SCMP_ACT_ALLOW",
                "excludes": {"arches": ["SCMP_ARCH_X86_64"]},
            }
        ],
        architectures=["SCMP_ARCH_X86_64", "SCMP_ARCH_AARCH64"],
    )
    assert any(f.code == "dangerous-syscall" for f in audit_profile(partial_exclude).findings)


def test_conflicting_duplicate_and_corrupt_profiles() -> None:
    text = _profile(
        "SCMP_ACT_ERRNO",
        [
            {"names": ["ptrace", "ptrace"], "action": "SCMP_ACT_ALLOW"},
            {"names": ["ptrace"], "action": "SCMP_ACT_KILL_PROCESS"},
        ],
        architectures=["SCMP_ARCH_X86_64"],
    )
    result = audit_profile(text)
    codes = [(f.code, f.severity, f.syscall) for f in result.findings]
    assert ("duplicate-syscall", "low", None) in codes
    assert ("conflicting-rule", "low", "ptrace") in codes
    assert ("dangerous-syscall", "high", "ptrace") in codes

    corrupt = [
        (
            '{"defaultAction": "SCMP_ACT_ERRNO", "defaultAction": "SCMP_ACT_ALLOW"}',
            "duplicate JSON key",
        ),
        ('{"defaultAction": "SCMP_ACT_ERRNO", "x": NaN}', "invalid JSON constant"),
        (
            json.dumps(
                {
                    "defaultAction": "SCMP_ACT_ERRNO",
                    "flags": "bad",
                }
            ),
            "flags must be a list",
        ),
        (
            json.dumps(
                {
                    "defaultAction": "SCMP_ACT_ERRNO",
                    "syscalls": [{"names": ["read"], "action": "SCMP_ACT_ALLOW", "args": [1]}],
                }
            ),
            r"args\[0\] must be an object",
        ),
        (
            json.dumps(
                {
                    "defaultAction": "SCMP_ACT_ERRNO",
                    "syscalls": [
                        {
                            "names": ["read"],
                            "action": "SCMP_ACT_ALLOW",
                            "includes": {"arches": "x86_64"},
                        }
                    ],
                }
            ),
            "includes.arches must be a list",
        ),
    ]
    for payload, message in corrupt:
        with pytest.raises(AuditError, match=message):
            audit_profile(payload)

    bom = "\ufeff" + _profile(
        "SCMP_ACT_ERRNO", [], architectures=["SCMP_ARCH_X86_64"], flags=["SECCOMP_FILTER_FLAG_LOG"]
    )
    assert audit_profile(bom).findings == ()


def test_multi_file_directory_and_binary_inputs(
    tmp_path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    profiles = tmp_path / "profiles"
    nested = profiles / "nested"
    nested.mkdir(parents=True)
    bad = _profile(
        "SCMP_ACT_ERRNO",
        [{"names": ["ptrace"], "action": "SCMP_ACT_ALLOW"}],
        architectures=["SCMP_ARCH_X86_64"],
    )
    good = _profile("SCMP_ACT_ERRNO", [], architectures=["SCMP_ARCH_X86_64"])
    (profiles / "a.json").write_text(bad, encoding="utf-8")
    (nested / "b.json").write_text(good, encoding="utf-8")
    (profiles / "notes.txt").write_text("ignored", encoding="utf-8")

    assert main([str(profiles)]) == 0
    out = capsys.readouterr().out
    assert "a.json" in out and "b.json" in out
    assert "total findings: 1 (high=1, medium=0, low=0)" in out

    assert main([str(profiles), "--strict"]) == 1
    capsys.readouterr()

    assert main([str(profiles), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["file_count"] == 2
    assert data["finding_count"] == 1

    invalid = tmp_path / "invalid.json"
    invalid.write_text("{", encoding="utf-8")
    assert main([str(invalid)]) == 1
    assert "invalid JSON" in capsys.readouterr().err

    binary = tmp_path / "binary.json"
    binary.write_bytes(b"\xff\xfe\x00")
    assert main([str(binary)]) == 1
    assert "not valid UTF-8" in capsys.readouterr().err

    empty = tmp_path / "empty"
    empty.mkdir()
    assert main([str(empty)]) == 1
    assert "contains no *.json files" in capsys.readouterr().err

    monkeypatch.setattr(sys, "stdin", io.StringIO(good))
    assert main(["-", "--json"]) == 0
    stdin_data = json.loads(capsys.readouterr().out)
    assert stdin_data["profile"] == "-"


def test_fuzz_random_json_like_input_never_crashes() -> None:
    import random

    rng = random.Random(8080)
    alphabet = '{}[]",:0123456789 abcSCMP_ACT_ALLOWERRNO\\\n'
    for _ in range(300):
        payload = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 200)))
        try:
            result = audit_profile(payload)
        except AuditError:
            continue
        assert result.rule_count >= 0
