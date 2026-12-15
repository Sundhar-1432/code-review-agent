"""
Static analysis normalization, PR-diff relevance filtering, deduplication,
and LLM prompt context formatting for Semgrep and SonarQube findings.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

_HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(?P<start>\d+)(?:,(?P<count>\d+))? @@")

_SEVERITY_RANK = {
    "CRITICAL": 5,
    "BLOCKER": 5,
    "HIGH": 4,
    "ERROR": 4,
    "MEDIUM": 3,
    "WARNING": 3,
    "MAJOR": 3,
    "LOW": 2,
    "MINOR": 2,
    "INFO": 1,
}

_SEMGREP_SEVERITY_MAP = {
    "CRITICAL": "HIGH",
    "ERROR": "HIGH",
    "HIGH": "HIGH",
    "WARNING": "MEDIUM",
    "MEDIUM": "MEDIUM",
    "LOW": "LOW",
    "INFO": "INFO",
}

_CATEGORY_KEYWORDS = (
    ("sql_injection", ("sql injection", "sqli", "s3649", "formatted sql", "raw sql")),
    ("hardcoded_secret", ("hardcoded", "hard-coded", "password", "secret", "credential", "s2068", "api key")),
    ("weak_crypto", ("md5", "sha1", "sha-1", "weak hash", "weak cryptographic", "s4790", "insecure hash")),
    ("xss", ("cross-site scripting", "xss", "s5131", "html injection")),
    ("command_injection", ("command injection", "subprocess", "shell=true", "os.system", "s2076")),
    ("path_traversal", ("path traversal", "directory traversal", "s2083")),
    ("duplication", ("duplicat", "copy-paste", "repeated")),
)


def normalize_pr_path(path: str | None) -> str:
    """Normalize a repository-relative file path to POSIX without leading slashes."""
    return str(path or "").replace("\\", "/").strip().lstrip("/")


def _edit_type_name(file_info: Any) -> str:
    edit_type = getattr(file_info, "edit_type", None)
    if edit_type is None:
        return ""
    return str(getattr(edit_type, "name", edit_type)).upper()


def extract_changed_line_map(diff_files: Iterable[Any]) -> dict[str, dict[str, Any]]:
    """
    Build a map of changed PR files and their added/modified line numbers on the head side.

    Returns:
        {
            "path/to/file.py": {
                "edit_type": "MODIFIED" | "ADDED" | "RENAMED" | "DELETED",
                "all_lines_new": bool,
                "changed_lines": set[int],
            }
        }
    """
    changed_map: dict[str, dict[str, Any]] = {}
    for file_info in diff_files or ():
        filename = normalize_pr_path(getattr(file_info, "filename", ""))
        if not filename:
            continue
        edit_name = _edit_type_name(file_info)
        if edit_name.endswith("DELETED"):
            continue

        all_lines_new = edit_name.endswith("ADDED")
        changed_lines: set[int] = set()
        patch = getattr(file_info, "patch", None) or ""
        current_new_line = 0
        in_hunk = False
        for raw_line in patch.splitlines():
            hunk_match = _HUNK_HEADER_RE.match(raw_line)
            if hunk_match:
                current_new_line = int(hunk_match.group("start"))
                in_hunk = True
                continue
            if not in_hunk:
                continue
            if raw_line.startswith("+") and not raw_line.startswith("+++"):
                changed_lines.add(current_new_line)
                current_new_line += 1
            elif raw_line.startswith("-") and not raw_line.startswith("---"):
                continue
            elif raw_line.startswith("\\"):
                continue
            else:
                current_new_line += 1

        changed_map[filename] = {
            "edit_type": edit_name or "MODIFIED",
            "all_lines_new": all_lines_new,
            "changed_lines": changed_lines,
        }
    return changed_map


def _issue_matches_baseline(finding: dict[str, Any], baseline_index: set[tuple[str, str, str]]) -> bool:
    key = (
        str(finding.get("rule_id") or "").lower(),
        normalize_pr_path(finding.get("file_path")),
        str(finding.get("message") or "").strip().lower(),
    )
    return key in baseline_index


def filter_sonar_findings_for_pr(
    findings: list[dict[str, Any]],
    diff_files: Iterable[Any],
    *,
    baseline_findings: list[dict[str, Any]] | None = None,
    line_tolerance: int = 2,
) -> dict[str, Any]:
    """
    Partition SonarQube findings into PR-relevant new findings vs pre-existing issues.

    - Findings in files not touched by the PR are classified as pre-existing/unrelated.
    - Findings in added files are treated as new.
    - Findings in modified/renamed files are treated as new when their line falls within
      (or within ``line_tolerance`` of) a changed hunk line, and not present in ``baseline_findings``.
    """
    changed_map = extract_changed_line_map(diff_files)
    baseline_index: set[tuple[str, str, str]] = {
        (
            str(item.get("rule_id") or "").lower(),
            normalize_pr_path(item.get("file_path")),
            str(item.get("message") or "").strip().lower(),
        )
        for item in (baseline_findings or [])
    }

    relevant_findings: list[dict[str, Any]] = []
    preexisting_findings: list[dict[str, Any]] = []

    for finding in findings:
        item = dict(finding)
        norm_path = normalize_pr_path(item.get("file_path"))
        item["file_path"] = norm_path
        file_meta = changed_map.get(norm_path)
        if not file_meta:
            item["in_changed_file"] = False
            item["in_changed_lines"] = False
            item["is_new_in_pr"] = False
            preexisting_findings.append(item)
            continue

        item["in_changed_file"] = True
        if baseline_index and _issue_matches_baseline(item, baseline_index):
            item["in_changed_lines"] = False
            item["is_new_in_pr"] = False
            preexisting_findings.append(item)
            continue

        if file_meta["all_lines_new"]:
            item["in_changed_lines"] = True
            item["is_new_in_pr"] = True
            relevant_findings.append(item)
            continue

        line = item.get("line")
        end_line = item.get("end_line") or line
        changed_lines: set[int] = file_meta["changed_lines"]

        if isinstance(line, int) and line > 0 and changed_lines:
            start = max(1, line - line_tolerance)
            stop = max(start, (end_line if isinstance(end_line, int) else line) + line_tolerance)
            in_changed = any(changed_line in range(start, stop + 1) for changed_line in changed_lines)
        elif line is None and changed_lines:
            # File-level issues without a line number (e.g., module complexity) in a modified file
            # are excluded unless the file is newly added or has no baseline match.
            in_changed = False
        else:
            in_changed = bool(changed_lines)

        item["in_changed_lines"] = in_changed
        item["is_new_in_pr"] = in_changed
        if in_changed:
            relevant_findings.append(item)
        else:
            preexisting_findings.append(item)

    return {
        "relevant_findings": relevant_findings,
        "preexisting_findings": preexisting_findings,
        "changed_files": sorted(changed_map),
    }


def normalize_semgrep_finding(raw_finding: dict[str, Any]) -> dict[str, Any]:
    """Normalize a Semgrep finding dictionary into the shared static-analysis schema."""
    raw_sev = str(raw_finding.get("severity") or "INFO").upper()
    severity = _SEMGREP_SEVERITY_MAP.get(raw_sev, "INFO")
    metadata = raw_finding.get("metadata") or {}
    category = str(metadata.get("category") or "SECURITY").upper()
    issue_type = "VULNERABILITY" if category == "SECURITY" else category
    return {
        "tool": "semgrep",
        "rule_id": str(raw_finding.get("rule_id") or ""),
        "severity": severity,
        "raw_severity": raw_sev,
        "message": str(raw_finding.get("message") or "").strip(),
        "file_path": normalize_pr_path(raw_finding.get("file_path")),
        "line": raw_finding.get("start_line"),
        "end_line": raw_finding.get("end_line") or raw_finding.get("start_line"),
        "issue_key": None,
        "type": issue_type,
        "is_new_in_pr": True,
    }


def _infer_category(finding: dict[str, Any]) -> str:
    haystack = f"{finding.get('rule_id', '')} {finding.get('message', '')}".lower()
    for category, keywords in _CATEGORY_KEYWORDS:
        if any(keyword in haystack for keyword in keywords):
            return category
    return ""


def _finding_priority_key(finding: dict[str, Any]) -> tuple[int, int, str, int]:
    sev_rank = _SEVERITY_RANK.get(str(finding.get("severity") or "INFO").upper(), 1)
    issue_type = str(finding.get("type") or "").upper()
    security_rank = 3 if issue_type in ("VULNERABILITY", "SECURITY_HOTSPOT", "SECURITY") else (
        2 if issue_type == "BUG" else 1
    )
    line_num = finding.get("line")
    return (
        -sev_rank,
        -security_rank,
        str(finding.get("file_path") or ""),
        line_num if isinstance(line_num, int) else 0,
    )


def _are_duplicate_findings(left: dict[str, Any], right: dict[str, Any]) -> bool:
    if normalize_pr_path(left.get("file_path")) != normalize_pr_path(right.get("file_path")):
        return False

    left_line = left.get("line")
    right_line = right.get("line")
    if isinstance(left_line, int) and isinstance(right_line, int):
        if abs(left_line - right_line) > 2:
            return False
    elif left_line != right_line:
        return False

    if (
        left.get("rule_id")
        and right.get("rule_id")
        and str(left["rule_id"]).lower() == str(right["rule_id"]).lower()
    ):
        return True

    left_cat = _infer_category(left)
    right_cat = _infer_category(right)
    if left_cat and left_cat == right_cat:
        return True

    left_msg = str(left.get("message") or "").strip().lower()
    right_msg = str(right.get("message") or "").strip().lower()
    return bool(left_msg and left_msg == right_msg)


def combine_static_analysis_findings(
    semgrep_report: dict[str, Any] | None,
    sonar_report: dict[str, Any] | None,
    *,
    max_findings: int = 25,
) -> dict[str, Any]:
    """
    Normalize, deduplicate, prioritize, and cap findings from Semgrep and SonarQube.
    """
    semgrep_raw = (semgrep_report or {}).get("findings") or []
    sonar_raw = (sonar_report or {}).get("relevant_findings")
    if sonar_raw is None:
        sonar_raw = (sonar_report or {}).get("findings") or []

    normalized_all = [normalize_semgrep_finding(item) for item in semgrep_raw] + [
        dict(item, tool=item.get("tool") or "sonarqube") for item in sonar_raw
    ]
    normalized_all.sort(key=_finding_priority_key)

    deduplicated: list[dict[str, Any]] = []
    for candidate in normalized_all:
        merged = False
        for existing in deduplicated:
            if _are_duplicate_findings(existing, candidate):
                tools = list(existing.get("detected_by") or [existing["tool"]])
                if candidate["tool"] not in tools:
                    tools.append(candidate["tool"])
                existing["detected_by"] = tools
                # Keep the higher severity and richer rule metadata.
                if _SEVERITY_RANK.get(candidate.get("severity", ""), 0) > _SEVERITY_RANK.get(
                    existing.get("severity", ""), 0
                ):
                    existing["severity"] = candidate["severity"]
                if candidate.get("rule_id") and candidate["rule_id"] not in str(existing.get("rule_id", "")):
                    existing["related_rule_ids"] = list(
                        dict.fromkeys([*(existing.get("related_rule_ids") or []), candidate["rule_id"]])
                    )
                merged = True
                break
        if not merged:
            entry = dict(candidate)
            entry["detected_by"] = [entry["tool"]]
            deduplicated.append(entry)

    capped = deduplicated[: max(1, max_findings)] if deduplicated else []
    omitted_count = max(0, len(deduplicated) - len(capped))

    return {
        "findings": capped,
        "total_unique_findings": len(deduplicated),
        "omitted_findings_count": omitted_count,
        "semgrep_count": len(semgrep_raw),
        "sonar_relevant_count": len(sonar_raw),
        "sonar_preexisting_count": int((sonar_report or {}).get("preexisting_count", 0)),
        "semgrep_success": bool((semgrep_report or {}).get("success", False)),
        "sonar_success": bool((sonar_report or {}).get("success", False)),
        "sonar_error": (sonar_report or {}).get("error"),
    }


def format_static_analysis_context(combined: dict[str, Any], *, max_chars: int = 4000) -> str:
    """
    Format combined static-analysis findings into a compact, LLM-friendly context block.
    """
    findings = combined.get("findings") or []
    sonar_success = combined.get("sonar_success", False)
    sonar_error = combined.get("sonar_error")
    semgrep_success = combined.get("semgrep_success", False)

    lines: list[str] = []
    lines.append(
        f"Static analysis summary: "
        f"Semgrep={'ok' if semgrep_success else 'failed'} ({combined.get('semgrep_count', 0)} findings); "
        f"SonarQube={'ok' if sonar_success else 'failed'} "
        f"({combined.get('sonar_relevant_count', 0)} PR-relevant, "
        f"{combined.get('sonar_preexisting_count', 0)} pre-existing omitted)."
    )
    if not sonar_success and sonar_error:
        lines.append(f"SonarQube status note: SonarQube analysis failed ({sonar_error}).")

    if not findings:
        lines.append("No new PR-relevant static analysis findings were reported.")
        return "\n".join(lines)[:max_chars]

    lines.append("PR-relevant static analysis findings (verify each against the PR diff):")
    truncated = 0
    for idx, finding in enumerate(findings, start=1):
        tools = ", ".join(finding.get("detected_by") or [finding.get("tool", "unknown")])
        line_str = str(finding["line"]) if finding.get("line") is not None else "?"
        msg = str(finding.get("message") or "").replace("\n", " ").strip()[:240]
        entry = (
            f"{idx}. [{finding.get('severity', 'INFO')}] [{finding.get('type', 'ISSUE')}] "
            f"{finding.get('file_path', 'unknown')}:{line_str} "
            f"({tools}; rule={finding.get('rule_id', '')}): {msg}"
        )
        candidate_len = sum(len(item) + 1 for item in lines) + len(entry) + 80
        if candidate_len > max_chars:
            truncated = len(findings) - idx + 1
            break
        lines.append(entry)

    omitted = combined.get("omitted_findings_count", 0) + truncated
    if omitted:
        lines.append(f"... {omitted} additional lower-priority static analysis finding(s) omitted.")

    return "\n".join(lines)
