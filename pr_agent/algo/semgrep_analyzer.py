
"""
Semgrep integration for PR-Agent.

Scans the complete updated contents of changed PR files.
Does not modify the original repository or source files.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import tempfile
import time

from pathlib import Path, PurePosixPath
from typing import Any, Iterable


DEFAULT_SEMGREP_CONFIG = os.getenv(
    "SEMGREP_CONFIG",
    "p/default"
)

DEFAULT_TIMEOUT = 180


def _safe_relative_path(filename: str) -> Path:
    """
    Convert a PR file path into a safe relative Windows/Linux path.

    Azure DevOps paths can start with '/'.
    Reject path traversal and absolute drive paths.
    """

    normalized = str(filename).replace("\\", "/").strip()
    normalized = normalized.lstrip("/")

    parts = [
        part for part in normalized.split("/")
        if part not in ("", ".")
    ]

    if not parts:
        raise ValueError("Empty filename")

    if ".." in parts:
        raise ValueError("Path traversal detected")

    if ":" in parts[0]:
        raise ValueError("Absolute drive paths are not allowed")

    return Path(*PurePosixPath("/".join(parts)).parts)


def _edit_type_name(file_info: Any) -> str:
    """Get the PR-Agent file edit type."""

    edit_type = getattr(file_info, "edit_type", None)

    if edit_type is None:
        return ""

    return str(getattr(edit_type, "name", edit_type)).upper()


def _extract_finding_path(
    raw_path: str,
    scan_root: Path
) -> str:
    """Convert Semgrep's path into a relative path."""

    candidate = Path(raw_path)

    if not candidate.is_absolute():
        candidate = scan_root / candidate

    try:
        return candidate.resolve().relative_to(
            scan_root.resolve()
        ).as_posix()

    except ValueError:
        return str(raw_path).replace("\\", "/")


def _parse_findings(
    data: dict,
    scan_root: Path
) -> list[dict]:
    """Convert Semgrep JSON results into structured findings."""

    findings = []

    for result in data.get("results", []):

        extra = result.get("extra") or {}

        metadata = extra.get("metadata") or {}

        start = result.get("start") or {}
        end = result.get("end") or {}

        finding = {
            "rule_id": result.get("check_id"),

            "file_path": _extract_finding_path(
                result.get("path", ""),
                scan_root
            ),

            "start_line": start.get("line"),
            "end_line": end.get("line"),

            "severity": (
                extra.get("severity")
                or metadata.get("severity")
                or "INFO"
            ),

            "message": extra.get("message", ""),

            "code": extra.get("lines", ""),

            "metadata": metadata,

            "fix": extra.get("fix")
        }

        findings.append(finding)

    return findings


def run_semgrep(
    scan_root: Path,
    config: str = DEFAULT_SEMGREP_CONFIG,
    timeout: int = DEFAULT_TIMEOUT,
    semgrep_executable: str = "semgrep"
) -> dict:
    """
    Execute Semgrep against a directory.

    Returns structured JSON findings.
    """

    if not scan_root.exists() or not scan_root.is_dir():
        return {
            "success": False,
            "findings": [],
            "errors": ["Scan directory does not exist"],
        }

    executable = shutil.which(semgrep_executable)

    if executable is None:
        return {
            "success": False,
            "findings": [],
            "errors": [
                "Semgrep executable not found. Install Semgrep "
                "and ensure it is available in PATH."
            ],
        }

    command = [
        executable,
        "scan",
        "--config",
        config,
        "--json",
        "--metrics=off",
        "--quiet",
        "."
    ]

    start_time = time.monotonic()

    try:
        completed = subprocess.run(
            command,
            cwd=str(scan_root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False
        )

    except subprocess.TimeoutExpired:
        return {
            "success": False,
            "findings": [],
            "errors": [
                f"Semgrep timed out after {timeout} seconds"
            ],
        }

    except OSError as exc:
        return {
            "success": False,
            "findings": [],
            "errors": [f"Could not execute Semgrep: {exc}"],
        }

    duration = round(time.monotonic() - start_time, 2)

    try:
        data = json.loads(completed.stdout)

    except (json.JSONDecodeError, TypeError):
        return {
            "success": False,
            "findings": [],
            "errors": [
                "Could not parse Semgrep JSON output.",
                completed.stderr[-4000:]
            ],
            "return_code": completed.returncode,
        }

    if completed.returncode != 0:
        return {
            "success": False,
            "findings": [],
            "errors": [
                completed.stderr[-4000:]
                or f"Semgrep exited with code {completed.returncode}"
            ],
            "return_code": completed.returncode,
        }

    findings = _parse_findings(data, scan_root)

    return {
        "success": True,
        "findings": findings,
        "finding_count": len(findings),
        "duration_seconds": duration,
        "return_code": completed.returncode,
        "errors": []
    }


def analyze_diff_files(
    diff_files: Iterable[Any],
    config: str = DEFAULT_SEMGREP_CONFIG,
    timeout: int = DEFAULT_TIMEOUT,
    semgrep_executable: str = "semgrep"
) -> dict:
    """
    Analyze complete updated contents of PR changed files.

    Expected FilePatchInfo attributes:
        filename
        head_file
        edit_type
        head_file_is_complete
        content_fetch_failed
    """

    scanned_files = []
    skipped_files = []

    with tempfile.TemporaryDirectory(
        prefix="pragent-semgrep-"
    ) as temporary_directory:

        scan_root = Path(temporary_directory).resolve()

        for file_info in diff_files:

            filename = getattr(file_info, "filename", None)

            if not filename:
                skipped_files.append({
                    "file": "unknown",
                    "reason": "Missing filename"
                })
                continue

            # Deleted files have no updated source to scan.
            if _edit_type_name(file_info).endswith("DELETED"):
                skipped_files.append({
                    "file": filename,
                    "reason": "Deleted file"
                })
                continue

            # Do not scan content that the provider could not retrieve.
            if getattr(file_info, "content_fetch_failed", False):
                skipped_files.append({
                    "file": filename,
                    "reason": "Source content retrieval failed"
                })
                continue

            # Do not treat a partial file as a complete source file.
            if not getattr(
                file_info,
                "head_file_is_complete",
                True
            ):
                skipped_files.append({
                    "file": filename,
                    "reason": "Updated source content is incomplete"
                })
                continue

            head_file = getattr(file_info, "head_file", None)

            if not isinstance(head_file, str):
                skipped_files.append({
                    "file": filename,
                    "reason": "Updated source content is unavailable"
                })
                continue

            if "\x00" in head_file:
                skipped_files.append({
                    "file": filename,
                    "reason": "Binary or non-text file"
                })
                continue

            try:
                relative_path = _safe_relative_path(filename)

                destination = (
                    scan_root / relative_path
                ).resolve()

                # Ensure the destination stays inside the temp directory.
                destination.relative_to(scan_root)

                destination.parent.mkdir(
                    parents=True,
                    exist_ok=True
                )

                with destination.open(
                    "w",
                    encoding="utf-8",
                    newline=""
                ) as output_file:
                    output_file.write(head_file)

                scanned_files.append(
                    relative_path.as_posix()
                )

            except (ValueError, OSError) as exc:
                skipped_files.append({
                    "file": filename,
                    "reason": str(exc)
                })

        if not scanned_files:
            return {
                "success": True,
                "message": "No eligible changed files to scan.",
                "findings": [],
                "finding_count": 0,
                "files_scanned": [],
                "skipped_files": skipped_files,
                "errors": []
            }

        # Run Semgrep against the temporary changed-file workspace.
        report = run_semgrep(
            scan_root=scan_root,
            config=config,
            timeout=timeout,
            semgrep_executable=semgrep_executable
        )

        report["files_scanned"] = scanned_files
        report["skipped_files"] = skipped_files

        return report


def main() -> int:
    """
    Standalone directory scan for testing the analyzer.

    This mode scans the supplied directory.
    It does not require a PR-Agent FilePatchInfo object.
    """

    parser = argparse.ArgumentParser(
        description="Semgrep analyzer for PR-Agent"
    )

    parser.add_argument(
        "--path",
        required=True,
        help="Directory to scan"
    )

    parser.add_argument(
        "--config",
        default=DEFAULT_SEMGREP_CONFIG,
        help="Semgrep ruleset or local rules directory"
    )

    parser.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT
    )

    parser.add_argument(
        "--semgrep-bin",
        default="semgrep"
    )

    args = parser.parse_args()

    report = run_semgrep(
        scan_root=Path(args.path).resolve(),
        config=args.config,
        timeout=args.timeout,
        semgrep_executable=args.semgrep_bin
    )

    print(json.dumps(report, indent=2, ensure_ascii=False))

    return 0 if report["success"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
