"""
SonarQube integration for PR-Agent.

Executes SonarScanner CLI against a complete repository checkout, polls the
SonarQube Compute Engine task until completion, retrieves issues and security
hotspots via the SonarQube Web API with pagination, and normalizes findings.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlparse, urlunparse

import requests

from pr_agent.config_loader import get_settings
from pr_agent.log import get_logger

DEFAULT_SONAR_HOST_URL = "http://localhost:9000"
DEFAULT_SONAR_TIMEOUT = 600
DEFAULT_POLL_INTERVAL = 2.0
DEFAULT_WINDOWS_SCANNER_PATH = (
    r"D:\SonarScanner\sonar-scanner-8.1.0.6389-windows-x64\bin\sonar-scanner.bat"
)
MAX_API_PAGE_SIZE = 500
# SonarQube Web API caps issue/hotspot pagination at 10,000 results.
SONAR_MAX_SEARCH_WINDOW = 10_000

_SEVERITY_MAP = {
    "BLOCKER": "HIGH",
    "CRITICAL": "HIGH",
    "HIGH": "HIGH",
    "MAJOR": "MEDIUM",
    "MEDIUM": "MEDIUM",
    "MINOR": "LOW",
    "LOW": "LOW",
    "INFO": "INFO",
}

_IMPACT_TYPE_MAP = {
    "SECURITY": "VULNERABILITY",
    "RELIABILITY": "BUG",
    "MAINTAINABILITY": "CODE_SMELL",
}


class SonarAnalyzerError(Exception):
    """Base exception for SonarQube analysis failures."""


class SonarConfigurationError(SonarAnalyzerError):
    """Raised when SonarQube configuration is missing or invalid."""


class SonarScannerNotFoundError(SonarAnalyzerError):
    """Raised when the SonarScanner CLI executable cannot be located."""


class SonarExecutionError(SonarAnalyzerError):
    """Raised when SonarScanner execution or Compute Engine processing fails."""


class SonarTimeoutError(SonarAnalyzerError):
    """Raised when SonarScanner execution or CE polling exceeds the timeout."""


class SonarAPIError(SonarAnalyzerError):
    """Raised when the SonarQube Web API returns an error or unexpected payload."""


class SonarAuthenticationError(SonarAPIError):
    """Raised when SonarQube rejects credentials (HTTP 401 or invalid token)."""


class SonarAuthorizationError(SonarAPIError):
    """Raised when SonarQube denies access to an endpoint or project (HTTP 403)."""


@dataclass(frozen=True)
class SonarConfig:
    """Validated runtime configuration for SonarQube analysis."""

    host_url: str
    token: str
    project_key: str
    scanner_path: str
    timeout: int = DEFAULT_SONAR_TIMEOUT
    poll_interval: float = DEFAULT_POLL_INTERVAL
    project_name: str = ""
    enabled: bool = True
    graceful_degradation: bool = True
    compare_target_branch: bool = True
    max_findings_for_llm: int = 25


def _redact_secrets(text: str, secrets: tuple[str, ...]) -> str:
    """Replace any non-empty secret strings in logs or error messages."""
    redacted = text or ""
    for secret in secrets:
        if secret and len(secret) >= 4:
            redacted = redacted.replace(secret, "***")
    return redacted


def _read_dotenv_vars(dotenv_path: Path) -> dict[str, str]:
    """Read key=value pairs from a local .env file without mutating os.environ."""
    if not dotenv_path.is_file():
        return {}
    values: dict[str, str] = {}
    try:
        content = dotenv_path.read_text(encoding="utf-8")
    except OSError as exc:
        get_logger().warning(f"Could not read .env file {dotenv_path}: {exc}")
        return {}
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            continue
        key, raw_value = line.split("=", 1)
        key = key.strip()
        if not key:
            continue
        value = raw_value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
            value = value[1:-1]
        values[key] = value
    return values


def classify_token_type(token: str) -> str:
    """Classify a SonarQube token prefix without exposing the secret value."""
    cleaned = token.strip()
    if cleaned.startswith("squ_"):
        return "user_token"
    if cleaned.startswith("sqp_"):
        return "project_analysis_token"
    if cleaned.startswith("sqa_"):
        return "global_analysis_token"
    return "unknown_or_legacy_token"


def _sanitize_token_value(raw_token: str) -> str:
    value = str(raw_token or "").strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
        value = value[1:-1].strip()
    if value.lower().startswith("bearer "):
        value = value[7:].strip()
    return value


def _resolve_env_or_setting(
    env_name: str,
    setting_key: str,
    dotenv_vars: dict[str, str],
    sonar_settings: dict[str, Any],
    default: str = "",
) -> str:
    env_val = os.getenv(env_name)
    if env_val is not None and env_val.strip():
        return env_val.strip()
    dotenv_val = dotenv_vars.get(env_name)
    if isinstance(dotenv_val, str) and dotenv_val.strip():
        return dotenv_val.strip()
    setting_val = sonar_settings.get(setting_key)
    if setting_val is not None and str(setting_val).strip():
        return str(setting_val).strip()
    return default


def sanitize_project_key(raw_key: str) -> str:
    """Convert an arbitrary repository identifier into a valid SonarQube project key."""
    cleaned = re.sub(r"[^a-zA-Z0-9._:-]+", "-", raw_key.strip()).strip("-")
    if not cleaned or cleaned.isdigit():
        cleaned = f"pragent-{cleaned or 'project'}"
    return cleaned[:400]


def resolve_scanner_executable(configured_path: str = "") -> str:
    """Locate the SonarScanner CLI executable or raise SonarScannerNotFoundError."""
    candidates: list[str] = []
    if configured_path and configured_path.strip():
        candidates.append(configured_path.strip())

    env_path = os.getenv("SONAR_SCANNER_PATH", "").strip()
    if env_path and env_path not in candidates:
        candidates.append(env_path)

    for candidate in candidates:
        candidate_path = Path(candidate)
        if candidate_path.is_file():
            return str(candidate_path)
        which_hit = shutil.which(candidate)
        if which_hit:
            return which_hit

    for name in ("sonar-scanner", "sonar-scanner.bat", "sonar-scanner.cmd"):
        which_hit = shutil.which(name)
        if which_hit:
            return which_hit

    default_win = Path(DEFAULT_WINDOWS_SCANNER_PATH)
    if default_win.is_file():
        return str(default_win)

    raise SonarScannerNotFoundError(
        "SonarScanner CLI not found. Set SONAR_SCANNER_PATH or add sonar-scanner to PATH."
    )


def load_sonar_config(
    *,
    project_key: str | None = None,
    host_url: str | None = None,
    token: str | None = None,
    scanner_path: str | None = None,
    timeout: int | None = None,
    default_project_key: str = "",
    dotenv_path: Path | None = None,
) -> SonarConfig:
    """Load and validate SonarQube configuration from environment, .env, and PR-Agent settings."""
    settings = get_settings()
    raw_sonar_settings = settings.get("sonar") or {}
    sonar_settings = dict(raw_sonar_settings) if isinstance(raw_sonar_settings, dict) else {}

    resolved_dotenv = dotenv_path
    if resolved_dotenv is None:
        cwd_env = Path.cwd() / ".env"
        repo_env = Path(__file__).resolve().parents[2] / ".env"
        resolved_dotenv = cwd_env if cwd_env.is_file() else repo_env
    dotenv_vars = _read_dotenv_vars(resolved_dotenv)

    resolved_host = (
        (host_url or "").strip()
        or _resolve_env_or_setting("SONAR_HOST_URL", "host_url", dotenv_vars, sonar_settings, DEFAULT_SONAR_HOST_URL)
    ).rstrip("/")
    parsed_host = urlparse(resolved_host)
    if parsed_host.scheme not in ("http", "https") or not parsed_host.netloc:
        raise SonarConfigurationError(
            f"Invalid SONAR_HOST_URL '{resolved_host}'. Expected an http:// or https:// URL."
        )

    resolved_token = _sanitize_token_value(
        (token or "").strip()
        or _resolve_env_or_setting("SONAR_TOKEN", "token", dotenv_vars, sonar_settings, "")
    )
    if not resolved_token:
        raise SonarConfigurationError(
            "SONAR_TOKEN is not configured. Set SONAR_TOKEN in the environment, .env, or .secrets.toml."
        )

    resolved_project_key = (
        (project_key or "").strip()
        or _resolve_env_or_setting("SONAR_PROJECT_KEY", "project_key", dotenv_vars, sonar_settings, "")
        or default_project_key.strip()
    )
    if not resolved_project_key:
        raise SonarConfigurationError(
            "SONAR_PROJECT_KEY is not configured and no repository project key could be derived."
        )
    resolved_project_key = sanitize_project_key(resolved_project_key)

    raw_scanner = (
        (scanner_path or "").strip()
        or _resolve_env_or_setting("SONAR_SCANNER_PATH", "scanner_path", dotenv_vars, sonar_settings, "")
    )
    resolved_scanner = resolve_scanner_executable(raw_scanner)

    raw_timeout = (
        timeout
        if timeout is not None
        else _resolve_env_or_setting(
            "SONAR_TIMEOUT", "timeout", dotenv_vars, sonar_settings, str(DEFAULT_SONAR_TIMEOUT)
        )
    )
    try:
        resolved_timeout = int(raw_timeout)
    except (TypeError, ValueError) as exc:
        raise SonarConfigurationError(f"Invalid SONAR_TIMEOUT value: {raw_timeout!r}") from exc
    if resolved_timeout <= 0:
        raise SonarConfigurationError(f"SONAR_TIMEOUT must be positive, got {resolved_timeout}")

    raw_poll = sonar_settings.get("poll_interval", DEFAULT_POLL_INTERVAL)
    try:
        poll_interval = float(raw_poll)
    except (TypeError, ValueError):
        poll_interval = DEFAULT_POLL_INTERVAL
    poll_interval = max(0.2, poll_interval)

    raw_max_llm = sonar_settings.get("max_findings_for_llm", 25)
    try:
        max_findings_for_llm = max(1, int(raw_max_llm))
    except (TypeError, ValueError):
        max_findings_for_llm = 25

    return SonarConfig(
        host_url=resolved_host,
        token=resolved_token,
        project_key=resolved_project_key,
        scanner_path=resolved_scanner,
        timeout=resolved_timeout,
        poll_interval=poll_interval,
        project_name=resolved_project_key,
        enabled=bool(sonar_settings.get("enabled", True)),
        graceful_degradation=bool(sonar_settings.get("graceful_degradation", True)),
        compare_target_branch=bool(sonar_settings.get("compare_target_branch", True)),
        max_findings_for_llm=max_findings_for_llm,
    )


class SonarQubeClient:
    """Minimal authenticated HTTP client for the SonarQube Web API."""

    def __init__(self, host_url: str, token: str, timeout: float = 30.0) -> None:
        self.host_url = host_url.rstrip("/")
        self.token = _sanitize_token_value(token)
        self.token_type = classify_token_type(self.token)
        self.timeout = timeout
        self._session = requests.Session()
        # SonarQube 9.9+ and 26.x support Bearer authentication for Web API requests.
        self._session.headers.update(
            {
                "Accept": "application/json",
                "Authorization": f"Bearer {self.token}",
            }
        )

    @staticmethod
    def _extract_error_detail(response: requests.Response, secret: str) -> str:
        body = (response.text or "").strip()
        try:
            payload = response.json()
        except ValueError:
            payload = None
        if isinstance(payload, dict):
            errors = payload.get("errors")
            if isinstance(errors, list) and errors:
                msgs = [str(err.get("msg") or "") for err in errors if isinstance(err, dict)]
                joined = "; ".join(m for m in msgs if m)
                if joined:
                    return _redact_secrets(joined, (secret,))
            if payload.get("message"):
                return _redact_secrets(str(payload["message"]), (secret,))
        return _redact_secrets(body[:500], (secret,))

    def _request(self, method: str, path: str, **kwargs: Any) -> Any:
        url = f"{self.host_url}{path}"
        kwargs.setdefault("timeout", self.timeout)
        try:
            response = self._session.request(method, url, **kwargs)
        except requests.RequestException as exc:
            raise SonarAPIError(
                f"Failed to connect to SonarQube at {self.host_url}: "
                f"{_redact_secrets(str(exc), (self.token,))}"
            ) from exc

        if response.status_code == 401:
            detail = self._extract_error_detail(response, self.token)
            suffix = f" Details: {detail}" if detail else ""
            raise SonarAuthenticationError(
                f"SonarQube authentication failed (HTTP 401) for {path}. "
                f"Verify SONAR_TOKEN is valid and not expired.{suffix}"
            )
        if response.status_code == 403:
            detail = self._extract_error_detail(response, self.token)
            hint = ""
            if self.token_type in ("project_analysis_token", "global_analysis_token"):
                hint = (
                    f" Detected token type '{self.token_type}' (sqp_/sqa_), which can submit scans "
                    "but is not permitted to query Web API endpoints. Use a User Token (squ_) instead."
                )
            elif path == "/api/projects/search":
                hint = " /api/projects/search requires 'Administer System' permission."
            suffix = f" Server message: {detail}." if detail else ""
            raise SonarAuthorizationError(
                f"SonarQube authorization denied (HTTP 403) for {path}.{suffix}{hint}"
            )
        if response.status_code >= 400:
            detail = self._extract_error_detail(response, self.token)
            raise SonarAPIError(f"SonarQube API {path} returned HTTP {response.status_code}: {detail}")

        if not response.text.strip():
            return {}
        try:
            return response.json()
        except ValueError as exc:
            raise SonarAPIError(f"SonarQube API {path} returned invalid JSON.") from exc

    def get_system_status(self) -> dict[str, Any]:
        """Verify SonarQube server status and version."""
        data = self._request("GET", "/api/system/status")
        if not isinstance(data, dict):
            raise SonarAPIError("Unexpected response from /api/system/status")
        return data

    def validate_authentication(self) -> bool:
        """Check whether the configured SONAR_TOKEN is valid."""
        data = self._request("GET", "/api/authentication/validate")
        return bool(isinstance(data, dict) and data.get("valid", False))

    def get_server_capabilities(self) -> dict[str, Any]:
        """Inspect server status, version, edition, and native PR analysis support."""
        status_info = self.get_system_status()
        status = str(status_info.get("status", "")).upper()
        if status != "UP":
            raise SonarAPIError(f"SonarQube server is not UP (status={status or 'UNKNOWN'}).")

        edition = "community"
        try:
            nav = self._request("GET", "/api/navigation/global")
            if isinstance(nav, dict) and nav.get("edition"):
                edition = str(nav["edition"]).strip().lower()
        except SonarAPIError as exc:
            get_logger().debug(f"Could not query /api/navigation/global for edition detection: {exc}")

        supports_pr_analysis = edition in ("developer", "enterprise", "datacenter")
        return {
            "status": status,
            "version": str(status_info.get("version", "")),
            "edition": edition,
            "supports_pr_analysis": supports_pr_analysis,
        }

    def verify_api_credentials(self) -> dict[str, Any]:
        """Verify token validity and ensure it is not a scanner-only token."""
        if self.token_type in ("project_analysis_token", "global_analysis_token"):
            raise SonarAuthorizationError(
                f"Configured SONAR_TOKEN is a '{self.token_type}' (sqp_/sqa_), which cannot query "
                "SonarQube issues via the Web API. Generate a User Token (squ_) at /account/security "
                "with 'Browse' and 'Execute Analysis' permissions."
            )
        if not self.validate_authentication():
            raise SonarAuthenticationError(
                "SonarQube rejected SONAR_TOKEN during /api/authentication/validate. "
                "Verify the token is active and copied without extra characters."
            )
        return {"valid": True, "token_type": self.token_type}

    def check_project_access(self, project_key: str) -> dict[str, Any]:
        """Verify project visibility using least-privilege /api/components/show."""
        try:
            payload = self._request("GET", "/api/components/show", params={"component": project_key})
        except SonarAPIError as exc:
            if "HTTP 404" in str(exc):
                return {"exists": False, "accessible": False, "component": None}
            raise
        component = payload.get("component") if isinstance(payload, dict) else None
        return {"exists": True, "accessible": True, "component": component}

    def ensure_project_exists(self, project_key: str, project_name: str | None = None) -> None:
        """Ensure the SonarQube project exists without requiring Administer System for existing projects."""
        access = self.check_project_access(project_key)
        if access["exists"]:
            return

        name = (project_name or project_key).strip() or project_key
        try:
            self._request("POST", "/api/projects/create", data={"project": project_key, "name": name})
            get_logger().info(f"Created SonarQube project '{project_key}'")
        except SonarAuthorizationError as exc:
            raise SonarAuthorizationError(
                f"SonarQube project '{project_key}' does not exist (or is not visible) and the token "
                "lacks 'Create Projects' permission. Create the project in SonarQube UI or set "
                f"SONAR_PROJECT_KEY to an existing project key. ({exc})"
            ) from exc
        except SonarAPIError as exc:
            get_logger().warning(f"Could not auto-create SonarQube project '{project_key}': {exc}")
            raise

    def wait_for_ce_task(
        self,
        ce_task_id: str,
        *,
        timeout: float = DEFAULT_SONAR_TIMEOUT,
        poll_interval: float = DEFAULT_POLL_INTERVAL,
    ) -> dict[str, Any]:
        """Poll /api/ce/task until SUCCESS, FAILED, CANCELED, or timeout."""
        deadline = time.monotonic() + max(1.0, timeout)
        while True:
            payload = self._request("GET", "/api/ce/task", params={"id": ce_task_id})
            task = payload.get("task") if isinstance(payload, dict) else None
            if not isinstance(task, dict):
                raise SonarAPIError(f"Malformed Compute Engine response for task '{ce_task_id}'.")

            task_status = str(task.get("status", "")).upper()
            if task_status == "SUCCESS":
                return task
            if task_status in ("FAILED", "CANCELED"):
                err_msg = task.get("errorMessage") or f"Compute Engine task {ce_task_id} ended with {task_status}."
                raise SonarExecutionError(err_msg)

            if time.monotonic() >= deadline:
                raise SonarTimeoutError(
                    f"Timed out waiting for SonarQube Compute Engine task '{ce_task_id}' "
                    f"(last status: {task_status or 'UNKNOWN'})."
                )
            time.sleep(min(poll_interval, max(0.1, deadline - time.monotonic())))

    def fetch_issues(
        self,
        project_key: str,
        *,
        pull_request_id: str | None = None,
        include_resolved: bool = False,
    ) -> list[dict[str, Any]]:
        """Retrieve all issues for a project (or PR on Developer+ editions) using pagination."""
        all_issues: list[dict[str, Any]] = []
        page = 1
        while True:
            params: dict[str, Any] = {
                "componentKeys": project_key,
                "ps": MAX_API_PAGE_SIZE,
                "p": page,
            }
            if not include_resolved:
                params["resolved"] = "false"
            if pull_request_id:
                params["pullRequest"] = str(pull_request_id)

            payload = self._request("GET", "/api/issues/search", params=params)
            if not isinstance(payload, dict):
                raise SonarAPIError("Malformed response from /api/issues/search")

            batch = payload.get("issues") or []
            if not isinstance(batch, list):
                raise SonarAPIError("Unexpected 'issues' type in /api/issues/search response")
            all_issues.extend(batch)

            paging = payload.get("paging") or {}
            total = int(paging.get("total", len(all_issues)))
            if not batch or len(all_issues) >= total or page * MAX_API_PAGE_SIZE >= SONAR_MAX_SEARCH_WINDOW:
                break
            page += 1
        return all_issues

    def fetch_hotspots(
        self,
        project_key: str,
        *,
        pull_request_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Retrieve Security Hotspots (TO_REVIEW) for a project using pagination."""
        all_hotspots: list[dict[str, Any]] = []
        page = 1
        while True:
            params: dict[str, Any] = {
                "projectKey": project_key,
                "status": "TO_REVIEW",
                "ps": MAX_API_PAGE_SIZE,
                "p": page,
            }
            if pull_request_id:
                params["pullRequest"] = str(pull_request_id)

            try:
                payload = self._request("GET", "/api/hotspots/search", params=params)
            except SonarAPIError as exc:
                get_logger().warning(f"Could not fetch SonarQube security hotspots: {exc}")
                return all_hotspots

            if not isinstance(payload, dict):
                break
            batch = payload.get("hotspots") or []
            if not isinstance(batch, list):
                break
            all_hotspots.extend(batch)

            paging = payload.get("paging") or {}
            total = int(paging.get("total", len(all_hotspots)))
            if not batch or len(all_hotspots) >= total or page * MAX_API_PAGE_SIZE >= SONAR_MAX_SEARCH_WINDOW:
                break
            page += 1
        return all_hotspots


def parse_report_task(report_task_path: Path) -> dict[str, str]:
    """Parse SonarScanner's report-task.txt key=value file."""
    if not report_task_path.is_file():
        raise SonarExecutionError(f"SonarQube report-task.txt not found at {report_task_path}")
    result: dict[str, str] = {}
    for line in report_task_path.read_text(encoding="utf-8", errors="replace").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        result[key.strip()] = value.strip()
    if not result.get("ceTaskId"):
        raise SonarExecutionError(f"Missing ceTaskId in {report_task_path}")
    return result


def normalize_component_path(component: str, project_key: str) -> str:
    """Extract a clean POSIX-relative file path from a SonarQube component identifier."""
    raw = str(component or "").strip()
    prefix = f"{project_key}:"
    if raw.startswith(prefix):
        raw = raw[len(prefix):]
    elif ":" in raw:
        # Handle branch/PR-qualified component keys such as key:BRANCH:path
        parts = raw.split(":", 2)
        raw = parts[-1]
    return raw.replace("\\", "/").lstrip("/")


def _normalize_severity(raw_issue: dict[str, Any], default: str = "INFO") -> tuple[str, str]:
    """Map classic SonarQube severity or Clean Code impact severity to HIGH/MEDIUM/LOW/INFO."""
    raw_sev = str(raw_issue.get("severity") or "").upper()
    if not raw_sev:
        impacts = raw_issue.get("impacts") or []
        if isinstance(impacts, list) and impacts and isinstance(impacts[0], dict):
            raw_sev = str(impacts[0].get("severity") or "").upper()
    if not raw_sev:
        raw_sev = str(raw_issue.get("vulnerabilityProbability") or default).upper()
    normalized = _SEVERITY_MAP.get(raw_sev, default)
    return normalized, (raw_sev or normalized)


def _normalize_type(raw_issue: dict[str, Any], is_hotspot: bool = False) -> str:
    if is_hotspot:
        return "SECURITY_HOTSPOT"
    issue_type = str(raw_issue.get("type") or "").upper()
    if issue_type:
        return issue_type
    impacts = raw_issue.get("impacts") or []
    if isinstance(impacts, list) and impacts and isinstance(impacts[0], dict):
        quality = str(impacts[0].get("softwareQuality") or "").upper()
        if quality in _IMPACT_TYPE_MAP:
            return _IMPACT_TYPE_MAP[quality]
    return "CODE_SMELL"


def normalize_sonar_issue(
    raw_issue: dict[str, Any],
    project_key: str,
    *,
    is_hotspot: bool = False,
) -> dict[str, Any]:
    """Normalize a SonarQube issue or security hotspot into the common PR-Agent schema."""
    text_range = raw_issue.get("textRange") or {}
    raw_line = raw_issue.get("line") or text_range.get("startLine")
    try:
        start_line = int(raw_line) if raw_line is not None else None
    except (TypeError, ValueError):
        start_line = None

    raw_end_line = text_range.get("endLine") or start_line
    try:
        end_line = int(raw_end_line) if raw_end_line is not None else start_line
    except (TypeError, ValueError):
        end_line = start_line

    severity, raw_severity = _normalize_severity(raw_issue)
    issue_type = _normalize_type(raw_issue, is_hotspot=is_hotspot)
    file_path = normalize_component_path(str(raw_issue.get("component") or ""), project_key)
    rule_id = raw_issue.get("rule") or raw_issue.get("ruleKey") or ""

    return {
        "tool": "sonarqube",
        "rule_id": str(rule_id),
        "severity": severity,
        "raw_severity": raw_severity,
        "message": str(raw_issue.get("message") or "").strip(),
        "file_path": file_path,
        "line": start_line,
        "end_line": end_line,
        "issue_key": str(raw_issue.get("key") or ""),
        "type": issue_type,
        "status": str(raw_issue.get("status") or "OPEN"),
        "creation_date": raw_issue.get("creationDate"),
        "update_date": raw_issue.get("updateDate"),
        "effort": raw_issue.get("effort"),
        "tags": list(raw_issue.get("tags") or []),
    }


def _repo_defines_sonar_sources(repo_path: Path) -> bool:
    props_file = repo_path / "sonar-project.properties"
    if not props_file.is_file():
        return False
    try:
        text = props_file.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return bool(re.search(r"^\s*sonar\.sources\s*=", text, re.MULTILINE))


def _locate_report_task(work_dir: Path, repo_path: Path) -> Path:
    candidates = [
        work_dir / "report-task.txt",
        repo_path / ".scannerwork" / "report-task.txt",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return candidates[0]


def run_sonar_analysis(
    repo_path: Path,
    *,
    config: SonarConfig | None = None,
    project_key: str | None = None,
    branch_name: str | None = None,
    base_branch: str | None = None,
    pull_request_id: str | None = None,
    extra_properties: dict[str, str] | None = None,
) -> dict[str, Any]:
    """
    Execute SonarScanner against a repository checkout, wait for Compute Engine,
    and retrieve normalized issues and security hotspots from SonarQube.
    """
    resolved_repo = Path(repo_path).resolve()
    if not resolved_repo.is_dir():
        raise SonarConfigurationError(f"Repository path does not exist or is not a directory: {resolved_repo}")

    cfg = config or load_sonar_config(
        project_key=project_key,
        default_project_key=resolved_repo.name,
    )
    client = SonarQubeClient(cfg.host_url, cfg.token, timeout=min(30.0, float(cfg.timeout)))

    get_logger().info("SonarQube analysis started", project_key=cfg.project_key, host_url=cfg.host_url)
    capabilities = client.get_server_capabilities()
    client.verify_api_credentials()
    client.ensure_project_exists(cfg.project_key, cfg.project_name or cfg.project_key)
    get_logger().info(
        "SonarQube authentication successful",
        project_key=cfg.project_key,
        token_type=client.token_type,
    )

    use_pr_params = bool(
        capabilities.get("supports_pr_analysis")
        and pull_request_id
        and branch_name
        and base_branch
    )
    if pull_request_id and not capabilities.get("supports_pr_analysis"):
        get_logger().info(
            "SonarQube edition '{}' (version {}) does not support native pull request analysis; "
            "running full-project analysis on source branch '{}'",
            capabilities.get("edition"),
            capabilities.get("version"),
            branch_name or "current",
        )

    start_time = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="pragent-sonarwork-") as work_tmp:
        work_dir = Path(work_tmp).resolve()
        command: list[str] = [
            cfg.scanner_path,
            f"-Dsonar.host.url={cfg.host_url}",
            f"-Dsonar.projectKey={cfg.project_key}",
            f"-Dsonar.projectName={cfg.project_name or cfg.project_key}",
            f"-Dsonar.working.directory={work_dir}",
        ]
        if not _repo_defines_sonar_sources(resolved_repo):
            command.append("-Dsonar.sources=.")
        if use_pr_params:
            command.extend([
                f"-Dsonar.pullrequest.key={pull_request_id}",
                f"-Dsonar.pullrequest.branch={branch_name}",
                f"-Dsonar.pullrequest.base={base_branch}",
            ])
        if extra_properties:
            for key, value in extra_properties.items():
                command.append(f"-D{key}={value}")

        scanner_env = os.environ.copy()
        # Pass SONAR_TOKEN via environment rather than CLI args so secrets never appear in command strings.
        scanner_env["SONAR_TOKEN"] = cfg.token

        try:
            completed = subprocess.run(
                command,
                cwd=str(resolved_repo),
                env=scanner_env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=cfg.timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise SonarTimeoutError(
                f"SonarScanner timed out after {cfg.timeout} seconds."
            ) from exc
        except OSError as exc:
            raise SonarExecutionError(f"Failed to execute SonarScanner: {exc}") from exc

        stdout_clean = _redact_secrets(completed.stdout, (cfg.token,))
        stderr_clean = _redact_secrets(completed.stderr, (cfg.token,))

        if completed.returncode != 0:
            excerpt = (stderr_clean or stdout_clean)[-2500:]
            raise SonarExecutionError(
                f"SonarScanner exited with code {completed.returncode}: {excerpt}"
            )

        report_task_path = _locate_report_task(work_dir, resolved_repo)
        report_task = parse_report_task(report_task_path)
        ce_task_id = report_task["ceTaskId"]

        get_logger().info(
            "SonarQube analysis submitted",
            project_key=cfg.project_key,
            ce_task_id=ce_task_id,
            dashboard_url=report_task.get("dashboardUrl", ""),
        )

        elapsed = time.monotonic() - start_time
        remaining_timeout = max(5.0, float(cfg.timeout) - elapsed)
        ce_task = client.wait_for_ce_task(
            ce_task_id,
            timeout=remaining_timeout,
            poll_interval=cfg.poll_interval,
        )
        get_logger().info(
            "SonarQube analysis completed",
            project_key=cfg.project_key,
            ce_task_id=ce_task_id,
            status=ce_task.get("status"),
        )

    pr_query_id = str(pull_request_id) if use_pr_params else None
    raw_issues = client.fetch_issues(cfg.project_key, pull_request_id=pr_query_id)
    raw_hotspots = client.fetch_hotspots(cfg.project_key, pull_request_id=pr_query_id)

    normalized_findings = [
        normalize_sonar_issue(item, cfg.project_key, is_hotspot=False)
        for item in raw_issues
    ] + [
        normalize_sonar_issue(item, cfg.project_key, is_hotspot=True)
        for item in raw_hotspots
    ]

    duration = round(time.monotonic() - start_time, 2)
    get_logger().info(
        "SonarQube issues retrieved",
        project_key=cfg.project_key,
        issue_count=len(raw_issues),
        hotspot_count=len(raw_hotspots),
        total_findings=len(normalized_findings),
        duration_seconds=duration,
    )
    get_logger().info(f"SonarQube findings: {len(normalized_findings)}")

    return {
        "success": True,
        "tool": "sonarqube",
        "project_key": cfg.project_key,
        "host_url": cfg.host_url,
        "server_version": capabilities.get("version", ""),
        "server_edition": capabilities.get("edition", ""),
        "native_pr_analysis": use_pr_params,
        "ce_task_id": ce_task_id,
        "dashboard_url": report_task.get("dashboardUrl", ""),
        "findings": normalized_findings,
        "finding_count": len(normalized_findings),
        "issue_count": len(raw_issues),
        "hotspot_count": len(raw_hotspots),
        "duration_seconds": duration,
        "errors": [],
    }


def _severity_bucket(finding: dict[str, Any]) -> str:
    raw_sev = str(finding.get("raw_severity") or finding.get("severity") or "INFO").upper()
    if raw_sev in ("BLOCKER", "CRITICAL", "HIGH"):
        return "CRITICAL"
    if raw_sev in ("MAJOR", "MEDIUM"):
        return "MAJOR"
    if raw_sev in ("MINOR", "LOW"):
        return "MINOR"
    return "INFO"


def format_sonar_terminal_report(report: dict[str, Any], *, findings: list[dict[str, Any]] | None = None) -> str:
    """Format SonarQube analysis results for terminal output using actual API findings."""
    issue_list = list(findings if findings is not None else (report.get("findings") or []))
    if not issue_list:
        return "SonarQube analysis completed.\nNo issues found."

    counts = {"CRITICAL": 0, "MAJOR": 0, "MINOR": 0, "INFO": 0}
    for item in issue_list:
        counts[_severity_bucket(item)] += 1

    lines = [
        "========== SONARQUBE ANALYSIS ==========",
        "",
        f"Project: {report.get('project_key', '')}",
        "Analysis Status: SUCCESS",
        "",
        f"Total Issues: {len(issue_list)}",
        "",
        f"CRITICAL: {counts['CRITICAL']}",
        f"MAJOR: {counts['MAJOR']}",
        f"MINOR: {counts['MINOR']}",
        f"INFO: {counts['INFO']}",
        "",
    ]
    for item in issue_list:
        display_sev = item.get("raw_severity") or item.get("severity") or "INFO"
        display_line = item.get("line") if item.get("line") is not None else "-"
        lines.extend([
            "Issue:",
            f"Rule: {item.get('rule_id', '')}",
            f"File: {item.get('file_path', '')}",
            f"Line: {display_line}",
            f"Severity: {display_sev}",
            f"Message: {item.get('message', '')}",
            "",
        ])
    lines.append("========================================")
    return "\n".join(lines)


def diagnose_sonar_connection(
    *,
    project_key: str | None = None,
    host_url: str | None = None,
    token: str | None = None,
    dotenv_path: Path | None = None,
) -> dict[str, Any]:
    """
    Safely diagnose SonarQube connectivity, token presence/type, authentication,
    and project/issue API permissions without ever exposing SONAR_TOKEN.
    """
    settings = get_settings()
    raw_sonar_settings = settings.get("sonar") or {}
    sonar_settings = dict(raw_sonar_settings) if isinstance(raw_sonar_settings, dict) else {}

    resolved_dotenv = dotenv_path
    if resolved_dotenv is None:
        cwd_env = Path.cwd() / ".env"
        repo_env = Path(__file__).resolve().parents[2] / ".env"
        resolved_dotenv = cwd_env if cwd_env.is_file() else repo_env
    dotenv_vars = _read_dotenv_vars(resolved_dotenv)

    resolved_host = (
        (host_url or "").strip()
        or _resolve_env_or_setting("SONAR_HOST_URL", "host_url", dotenv_vars, sonar_settings, DEFAULT_SONAR_HOST_URL)
    ).rstrip("/")

    token_source = "unset"
    raw_token = ""
    if token and token.strip():
        raw_token = token
        token_source = "argument"
    elif os.getenv("SONAR_TOKEN", "").strip():
        raw_token = os.getenv("SONAR_TOKEN", "")
        token_source = "environment"
    elif isinstance(dotenv_vars.get("SONAR_TOKEN"), str) and dotenv_vars["SONAR_TOKEN"].strip():
        raw_token = dotenv_vars["SONAR_TOKEN"]
        token_source = ".env"
    elif sonar_settings.get("token") and str(sonar_settings["token"]).strip():
        raw_token = str(sonar_settings["token"])
        token_source = "settings"

    clean_token = _sanitize_token_value(raw_token)
    resolved_project = sanitize_project_key(
        (project_key or "").strip()
        or _resolve_env_or_setting("SONAR_PROJECT_KEY", "project_key", dotenv_vars, sonar_settings, "")
        or "code-review-agent"
    )

    result: dict[str, Any] = {
        "host_url": resolved_host,
        "project_key": resolved_project,
        "token_configured": bool(clean_token),
        "token_source": token_source,
        "token_type": classify_token_type(clean_token) if clean_token else "none",
        "server_reachable": False,
        "server_status": None,
        "server_version": None,
        "auth_valid": False,
        "project_accessible": False,
        "issues_api_accessible": False,
        "errors": [],
    }

    if not clean_token:
        result["errors"].append(
            "SONAR_TOKEN is not configured in environment, .env, or settings."
        )
        return result

    client = SonarQubeClient(resolved_host, clean_token, timeout=15.0)
    try:
        status_data = client.get_system_status()
        result["server_reachable"] = True
        result["server_status"] = status_data.get("status")
        result["server_version"] = status_data.get("version")
    except SonarAPIError as exc:
        result["errors"].append(f"Server connectivity check failed: {exc}")
        return result

    try:
        result["auth_valid"] = client.validate_authentication()
    except SonarAPIError as exc:
        result["errors"].append(f"Authentication validation failed: {exc}")
        return result

    if not result["auth_valid"]:
        result["errors"].append("Token is invalid or expired (/api/authentication/validate returned valid=false).")
        return result

    if result["token_type"] in ("project_analysis_token", "global_analysis_token"):
        result["errors"].append(
            f"Token type is '{result['token_type']}' (sqp_/sqa_). SonarQube restricts Web API endpoints "
            "for analysis-only tokens; generate a User Token (squ_) for PR-Agent."
        )
        return result

    try:
        access = client.check_project_access(resolved_project)
        result["project_exists"] = access["exists"]
        result["project_accessible"] = access["accessible"]
        if not access["exists"]:
            result["errors"].append(f"Project '{resolved_project}' was not found on SonarQube.")
    except SonarAPIError as exc:
        result["errors"].append(f"Project access check failed: {exc}")
        return result

    if result["project_accessible"]:
        try:
            client._request(
                "GET",
                "/api/issues/search",
                params={"componentKeys": resolved_project, "ps": 1, "p": 1},
            )
            result["issues_api_accessible"] = True
        except SonarAPIError as exc:
            result["errors"].append(f"Issues API check failed: {exc}")

    return result


def _handle_remove_readonly(func: Any, path: str, exc: BaseException) -> None:
    """Clear Windows read-only attribute on .git pack/index files during cleanup."""
    if isinstance(exc, PermissionError):
        os.chmod(path, stat.S_IWRITE)
        func(path)
    else:
        raise exc


def _safe_rmtree(path: Path) -> None:
    if path.exists():
        shutil.rmtree(path, onexc=_handle_remove_readonly)


def _strip_url_userinfo(url: str) -> str:
    parsed = urlparse(url)
    if not parsed.netloc:
        return url
    host_port = parsed.hostname or ""
    if ":" in host_port:
        host_port = f"[{host_port}]"
    if parsed.port is not None:
        host_port = f"{host_port}:{parsed.port}"
    return urlunparse(parsed._replace(netloc=host_port))


def _build_git_auth_header(pat: str) -> str:
    raw = f":{pat}".encode()
    encoded = base64.b64encode(raw).decode("ascii")
    return f"Authorization: Basic {encoded}"


def _run_git(
    args: list[str],
    *,
    cwd: Path | None = None,
    pat: str = "",
    origin_url: str = "",
    timeout: int = 180,
) -> subprocess.CompletedProcess[str]:
    cmd = ["git"]
    secrets: list[str] = []
    if pat:
        header = _build_git_auth_header(pat)
        secrets.extend([pat, header])
        if origin_url:
            parsed = urlparse(origin_url)
            scope = f"{parsed.scheme}://{parsed.netloc}" if parsed.scheme and parsed.netloc else origin_url
            cmd.extend(["-c", f"http.{scope}.extraHeader={header}"])
        else:
            cmd.extend(["-c", f"http.extraHeader={header}"])
    cmd.extend(args)

    try:
        completed = subprocess.run(
            cmd,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise SonarExecutionError(f"Git command timed out after {timeout}s: git {' '.join(args[:2])}") from exc
    except OSError as exc:
        raise SonarExecutionError(f"Failed to execute git: {exc}") from exc

    if completed.returncode != 0:
        err_text = _redact_secrets(completed.stderr or completed.stdout, tuple(secrets))
        raise SonarExecutionError(f"Git command failed ({completed.returncode}): {err_text[-1500:]}")
    return completed


def _extract_azure_checkout_details(git_provider: Any) -> dict[str, str]:
    pr = getattr(git_provider, "pr", None)
    raw_source = getattr(pr, "source_ref_name", None)
    raw_target = getattr(pr, "target_ref_name", None)
    source_ref = raw_source if isinstance(raw_source, str) else ""
    target_ref = raw_target if isinstance(raw_target, str) else ""
    source_branch = source_ref.removeprefix("refs/heads/")
    target_branch = target_ref.removeprefix("refs/heads/")
    raw_source_sha = getattr(getattr(pr, "last_merge_source_commit", None), "commit_id", None)
    raw_target_sha = getattr(getattr(pr, "last_merge_target_commit", None), "commit_id", None)
    source_sha = raw_source_sha if isinstance(raw_source_sha, str) else ""
    target_sha = raw_target_sha if isinstance(raw_target_sha, str) else ""

    remote_url = ""
    get_repo = getattr(git_provider, "_get_repo", None)
    if callable(get_repo):
        repo = get_repo()
        candidate_url = getattr(repo, "remote_url", None) or getattr(repo, "web_url", None)
        if isinstance(candidate_url, str):
            remote_url = candidate_url
    if not remote_url:
        org = str(get_settings().get("azure_devops.org", "") or "").rstrip("/")
        raw_project = getattr(git_provider, "workspace_slug", None)
        raw_repo_slug = getattr(git_provider, "repo_slug", None)
        project = raw_project if isinstance(raw_project, str) else ""
        repo_slug = raw_repo_slug if isinstance(raw_repo_slug, str) else ""
        if org and project and repo_slug:
            remote_url = f"{org}/{quote(project, safe='')}/_git/{quote(repo_slug, safe='')}"

    clean_url = _strip_url_userinfo(remote_url) if remote_url else ""
    pat = str(get_settings().get("azure_devops.pat", "") or "")
    if not pat:
        pat = str(os.getenv("AZURE_DEVOPS_PAT", "") or "")

    raw_pr_num = getattr(git_provider, "pr_num", None)
    pr_id = str(raw_pr_num) if isinstance(raw_pr_num, (int, str)) else ""

    return {
        "repo_url": clean_url,
        "pat": pat,
        "source_branch": source_branch,
        "target_branch": target_branch,
        "source_sha": source_sha,
        "target_sha": target_sha,
        "pr_id": pr_id,
    }


@contextmanager
def checkout_pr_repository(git_provider: Any, *, timeout: int = 180) -> Iterator[dict[str, Any]]:
    """
    Provide a clean local checkout of the PR source branch for full-repository scanning.

    Reuses an existing local checkout when the provider is local; otherwise clones into a
    temporary directory using transient HTTP auth headers and cleans up securely afterwards.
    """
    local_repo_path = getattr(git_provider, "repo_path", None)
    if (
        isinstance(local_repo_path, (str, Path))
        and str(local_repo_path).strip()
        and Path(str(local_repo_path)).is_dir()
    ):
        repo_dir = Path(str(local_repo_path)).resolve()
        source_branch = ""
        if callable(getattr(git_provider, "get_pr_branch", None)):
            branch_val = git_provider.get_pr_branch()
            source_branch = branch_val if isinstance(branch_val, str) else ""
        target_val = getattr(git_provider, "target_branch", None)
        pr_num_val = getattr(git_provider, "pr_num", None)
        yield {
            "repo_path": repo_dir,
            "source_branch": source_branch,
            "target_branch": target_val if isinstance(target_val, str) else "",
            "pr_id": str(pr_num_val) if isinstance(pr_num_val, (int, str)) else "",
            "is_temporary": False,
        }
        return

    details = _extract_azure_checkout_details(git_provider)
    repo_url = details["repo_url"]
    if not repo_url:
        raise SonarConfigurationError("Could not determine repository clone URL from git provider.")

    tmp_root = Path(tempfile.mkdtemp(prefix="pragent-sonar-repo-"))
    checkout_dir = tmp_root / "repo"
    try:
        source_branch = details["source_branch"]
        clone_args = ["clone", "--no-checkout"]
        if source_branch:
            clone_args.extend(["--branch", source_branch])
        clone_args.extend([repo_url, str(checkout_dir)])

        get_logger().info(
            "Cloning PR repository for SonarQube analysis",
            repo_url=repo_url,
            source_branch=source_branch or "default",
        )
        _run_git(clone_args, pat=details["pat"], origin_url=repo_url, timeout=timeout)

        checkout_target = details["source_sha"] or source_branch or "HEAD"
        _run_git(["checkout", "--force", checkout_target], cwd=checkout_dir, timeout=timeout)

        yield {
            "repo_path": checkout_dir,
            "source_branch": source_branch,
            "target_branch": details["target_branch"],
            "source_sha": details["source_sha"],
            "target_sha": details["target_sha"],
            "pr_id": details["pr_id"],
            "is_temporary": True,
        }
    finally:
        _safe_rmtree(tmp_root)


def derive_project_key_from_provider(git_provider: Any) -> str:
    """Build a deterministic SonarQube project key from provider metadata."""
    namespace = ""
    if callable(getattr(git_provider, "get_owning_namespace", None)):
        namespace = str(git_provider.get_owning_namespace() or "")
    workspace = str(getattr(git_provider, "workspace_slug", "") or "")
    repo = str(getattr(git_provider, "repo_slug", "") or "")
    parts = [part for part in (namespace, workspace, repo) if part]
    if parts:
        return sanitize_project_key("-".join(parts))
    return "pr-agent-sonar-project"


def main() -> int:
    """Standalone CLI entrypoint for testing SonarQube auth and analysis on a local directory."""
    parser = argparse.ArgumentParser(description="SonarQube analyzer for PR-Agent")
    parser.add_argument("--path", default=".", help="Repository root directory to scan")
    parser.add_argument("--project-key", default=None, help="SonarQube project key")
    parser.add_argument("--host-url", default=None, help="SonarQube server URL")
    parser.add_argument("--token", default=None, help="SonarQube authentication token")
    parser.add_argument("--scanner-path", default=None, help="Path to sonar-scanner executable")
    parser.add_argument("--timeout", type=int, default=None, help="Execution timeout in seconds")
    parser.add_argument(
        "--check-auth",
        action="store_true",
        help="Diagnose SonarQube connectivity, token type, authentication, and project permissions",
    )
    args = parser.parse_args()

    if args.check_auth:
        diag = diagnose_sonar_connection(
            project_key=args.project_key,
            host_url=args.host_url,
            token=args.token,
        )
        print(json.dumps(diag, indent=2, ensure_ascii=False))
        return 0 if (diag["auth_valid"] and diag["project_accessible"] and diag["issues_api_accessible"]) else 1

    try:
        repo_path = Path(args.path).resolve()
        cfg = load_sonar_config(
            project_key=args.project_key,
            host_url=args.host_url,
            token=args.token,
            scanner_path=args.scanner_path,
            timeout=args.timeout,
            default_project_key=repo_path.name,
        )
        report = run_sonar_analysis(repo_path, config=cfg)
        print(format_sonar_terminal_report(report))
        return 0
    except SonarAnalyzerError as exc:
        print(json.dumps({"success": False, "error": str(exc)}, indent=2))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
