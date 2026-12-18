"""Command-line interface for seccomp-audit."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path

from . import __version__
from .audit import AuditError, AuditResult, audit_profile, render_text, result_to_dict
from .gate import (
    GateError,
    add_ci_options,
    build_sarif,
    emit_format,
    finalize,
    suppression_line,
)

TOOL = "seccomp-audit"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="seccomp-audit",
        description="Audit seccomp JSON profiles for risky allowed syscalls.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "paths",
        nargs="+",
        metavar="path",
        help="seccomp profile JSON file, directory of *.json profiles, or - for stdin",
    )
    parser.add_argument("--json", action="store_true", help="emit the audit as JSON")
    add_ci_options(parser, "exit with code 1 when the profile has findings")
    return parser


def _collect_files(paths: Sequence[str]) -> tuple[list[tuple[str, Path | None]], list[str]]:
    inputs: list[tuple[str, Path | None]] = []
    errors: list[str] = []
    for raw in paths:
        if raw == "-":
            inputs.append(("-", None))
            continue
        path = Path(raw)
        if path.is_dir():
            found = sorted(
                item for item in path.rglob("*.json") if item.is_file() and not item.is_symlink()
            )
            if not found:
                errors.append(f"error: directory {raw} contains no *.json files")
            for item in found:
                inputs.append((str(item), item))
        elif path.is_file():
            inputs.append((raw, path))
        else:
            errors.append(f"error: cannot read {raw}: no such file or directory")
    return inputs, errors


def _read_text(label: str, path: Path | None) -> tuple[str | None, str | None]:
    if path is None:
        buffer = getattr(sys.stdin, "buffer", None)
        if buffer is None:
            text: str = sys.stdin.read()
            return text, None
        data: bytes = buffer.read()
    else:
        try:
            data = path.read_bytes()
        except OSError as exc:
            return None, f"error: cannot read {label}: {exc.strerror or exc}"
    try:
        return data.decode("utf-8-sig"), None
    except UnicodeDecodeError:
        return None, f"error: cannot read {label}: not valid UTF-8 text"


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    inputs, errors = _collect_files(args.paths)
    had_error = bool(errors)
    for message in errors:
        print(message, file=sys.stderr)

    results: list[tuple[str, AuditResult]] = []
    for label, path in inputs:
        text, read_error = _read_text(label, path)
        if read_error is not None:
            print(read_error, file=sys.stderr)
            had_error = True
            continue
        assert text is not None
        try:
            result = audit_profile(text, profile_name=label)
        except AuditError as exc:
            print(f"error: {label}: {exc}", file=sys.stderr)
            had_error = True
            continue
        results.append((label, result))

    records: list[dict[str, object]] = []
    owners: list[tuple[int, int]] = []
    for ri, (label, result) in enumerate(results):
        for fi, finding in enumerate(result.findings):
            records.append(
                {
                    "path": label,
                    "line": 1,
                    "code": finding.code,
                    "severity": finding.severity,
                    "message": finding.message,
                }
            )
            owners.append((ri, fi))
    try:
        outcome = finalize(records, args, tool=TOOL, version=__version__)
    except GateError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    filtered: list[tuple[str, AuditResult]] = []
    for ri, (label, result) in enumerate(results):
        kept = tuple(
            finding
            for fi, finding in enumerate(result.findings)
            if any(r == ri and f == fi for i, (r, f) in enumerate(owners) if i in outcome.kept_ids)
        )
        filtered.append((label, replace(result, findings=kept)))

    single = len(args.paths) == 1 and (args.paths[0] == "-" or Path(args.paths[0]).is_file())
    total = sum(len(result.findings) for _, result in filtered)
    counts: Counter[str] = Counter()
    for _, result in filtered:
        counts.update(finding.severity for finding in result.findings)

    fmt = emit_format(args)
    if fmt == "sarif":
        print(
            json.dumps(
                build_sarif(
                    TOOL, __version__, outcome.kept, suppressed_count=len(outcome.suppressed)
                ),
                indent=2,
            )
        )
    elif fmt == "json":
        if single and len(filtered) == 1:
            payload: dict[str, object] = result_to_dict(filtered[0][1])
        else:
            payload = {
                "file_count": len(filtered),
                "finding_count": total,
                "counts": {
                    "high": counts.get("high", 0),
                    "medium": counts.get("medium", 0),
                    "low": counts.get("low", 0),
                },
                "files": [{"path": label, **result_to_dict(result)} for label, result in filtered],
            }
        if outcome.suppressed:
            payload["suppressed_count"] = len(outcome.suppressed)
        print(json.dumps(payload, indent=2))
    elif single and len(filtered) == 1:
        print(render_text(filtered[0][1]))
        if outcome.suppressed:
            print(suppression_line(outcome))
    else:
        for index, (label, result) in enumerate(filtered):
            if index:
                print()
            print(f"== {label}")
            print(render_text(result))
        print()
        print(
            f"total findings: {total} "
            f"(high={counts.get('high', 0)}, medium={counts.get('medium', 0)}, "
            f"low={counts.get('low', 0)})"
        )
        if outcome.suppressed:
            print(suppression_line(outcome))

    if had_error or outcome.should_fail():
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
