"""Unit tests for SonarQube analyzer, PR checkout/filtering, and combined static analysis."""

from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from pr_agent.algo import sonar_analyzer
from pr_agent.algo.sonar_analyzer import (
    SonarAPIError,
    SonarAuthenticationError,
    SonarAuthorizationError,
    SonarConfig,
    SonarConfigurationError,
    SonarExecutionError,
    SonarQubeClient,
    SonarScannerNotFoundError,
    checkout_pr_repository,
    classify_token_type,
    derive_project_key_from_provider,
    diagnose_sonar_connection,
    format_sonar_terminal_report,
    load_sonar_config,
    normalize_component_path,
    normalize_sonar_issue,
    parse_report_task,
    resolve_scanner_executable,
    run_sonar_analysis,
)
from pr_agent.algo.static_analysis import (
    combine_static_analysis_findings,
    extract_changed_line_map,
    filter_sonar_findings_for_pr,
    format_static_analysis_context,
)
from pr_agent.algo.types import EDIT_TYPE, FilePatchInfo


class _FakeResponse:
    def __init__(self, status_code: int, payload=None, text: str = ""):
        self.status_code = status_code
        self._payload = payload
        self.text = text or ("" if payload is None else "{}")

    def json(self):
        return self._payload


def test_load_sonar_config_reads_dotenv_and_validates(tmp_path, monkeypatch):
    monkeypatch.delenv("SONAR_HOST_URL", raising=False)
    monkeypatch.delenv("SONAR_TOKEN", raising=False)
    monkeypatch.delenv("SONAR_PROJECT_KEY", raising=False)
    monkeypatch.delenv("SONAR_SCANNER_PATH", raising=False)
    monkeypatch.delenv("SONAR_TIMEOUT", raising=False)

    scanner = tmp_path / "sonar-scanner.bat"
    scanner.write_text("@echo off\n", encoding="utf-8")

    dotenv_file = tmp_path / ".env"
    dotenv_file.write_text(
        f"SONAR_HOST_URL=http://localhost:9000/\n"
        f"SONAR_TOKEN=squ_test_token_12345\n"
        f"SONAR_PROJECT_KEY=my demo/project\n"
        f"SONAR_SCANNER_PATH={scanner}\n"
        f"SONAR_TIMEOUT=450\n",
        encoding="utf-8",
    )

    cfg = load_sonar_config(dotenv_path=dotenv_file)
    assert cfg.host_url == "http://localhost:9000"
    assert cfg.token == "squ_test_token_12345"
    assert cfg.project_key == "my-demo-project"
    assert cfg.scanner_path == str(scanner)
    assert cfg.timeout == 450


def test_load_sonar_config_rejects_missing_token_and_bad_url(tmp_path, monkeypatch):
    monkeypatch.delenv("SONAR_TOKEN", raising=False)
    monkeypatch.delenv("SONAR_HOST_URL", raising=False)
    empty_env = tmp_path / ".env"
    empty_env.write_text("", encoding="utf-8")

    with pytest.raises(SonarConfigurationError, match="SONAR_TOKEN"):
        load_sonar_config(host_url="http://localhost:9000", project_key="demo", dotenv_path=empty_env)

    with pytest.raises(SonarConfigurationError, match="SONAR_HOST_URL"):
        load_sonar_config(host_url="ftp://localhost:9000", token="abc1234", project_key="demo", dotenv_path=empty_env)


def test_resolve_scanner_executable_missing(monkeypatch):
    monkeypatch.delenv("SONAR_SCANNER_PATH", raising=False)
    monkeypatch.setattr(sonar_analyzer.shutil, "which", lambda _name: None)
    monkeypatch.setattr(sonar_analyzer, "DEFAULT_WINDOWS_SCANNER_PATH", "Z:/nonexistent/sonar-scanner.bat")
    with pytest.raises(SonarScannerNotFoundError):
        resolve_scanner_executable("")


def test_parse_report_task_valid_and_invalid(tmp_path):
    report = tmp_path / "report-task.txt"
    report.write_text(
        "projectKey=demo\nserverUrl=http://localhost:9000\nceTaskId=AXyz123\ndashboardUrl=http://localhost:9000/dashboard?id=demo\n",
        encoding="utf-8",
    )
    parsed = parse_report_task(report)
    assert parsed["ceTaskId"] == "AXyz123"
    assert parsed["projectKey"] == "demo"

    bad_report = tmp_path / "bad.txt"
    bad_report.write_text("projectKey=demo\n", encoding="utf-8")
    with pytest.raises(SonarExecutionError, match="ceTaskId"):
        parse_report_task(bad_report)


def test_sonar_client_capabilities_and_ce_states(monkeypatch):
    client = SonarQubeClient("http://localhost:9000", "secret-token")

    responses = iter([
        _FakeResponse(200, {"status": "UP", "version": "26.9.0.129388"}),
        _FakeResponse(200, {"edition": "community"}),
    ])
    monkeypatch.setattr(client._session, "request", lambda *a, **kw: next(responses))
    caps = client.get_server_capabilities()
    assert caps == {
        "status": "UP",
        "version": "26.9.0.129388",
        "edition": "community",
        "supports_pr_analysis": False,
    }

    ce_success = iter([
        _FakeResponse(200, {"task": {"id": "t1", "status": "PENDING"}}),
        _FakeResponse(200, {"task": {"id": "t1", "status": "SUCCESS"}}),
    ])
    monkeypatch.setattr(client._session, "request", lambda *a, **kw: next(ce_success))
    monkeypatch.setattr(sonar_analyzer.time, "sleep", lambda _s: None)
    assert client.wait_for_ce_task("t1", timeout=10, poll_interval=0.01)["status"] == "SUCCESS"

    for bad_status in ("FAILED", "CANCELED"):
        monkeypatch.setattr(
            client._session,
            "request",
            lambda *a, status=bad_status, **kw: _FakeResponse(
                200, {"task": {"id": "t2", "status": status, "errorMessage": f"Task {status}"}}
            ),
        )
        with pytest.raises(SonarExecutionError, match=bad_status):
            client.wait_for_ce_task("t2", timeout=10, poll_interval=0.01)


def test_sonar_client_fetch_issues_pagination_and_redaction(monkeypatch):
    client = SonarQubeClient("http://localhost:9000", "my-super-secret-token")

    page_calls = []

    def _fake_request(method, url, **kwargs):
        page = kwargs["params"]["p"]
        page_calls.append(page)
        if page == 1:
            return _FakeResponse(
                200,
                {
                    "issues": [{"key": "i1", "rule": "python:S3649"}],
                    "paging": {"pageIndex": 1, "pageSize": 500, "total": 2},
                },
            )
        return _FakeResponse(
            200,
            {
                "issues": [{"key": "i2", "rule": "python:S2068"}],
                "paging": {"pageIndex": 2, "pageSize": 500, "total": 2},
            },
        )

    monkeypatch.setattr(client._session, "request", _fake_request)
    issues = client.fetch_issues("demo")
    assert page_calls == [1, 2]
    assert [i["key"] for i in issues] == ["i1", "i2"]

    monkeypatch.setattr(
        client._session,
        "request",
        lambda *a, **kw: _FakeResponse(500, text="boom my-super-secret-token"),
    )
    with pytest.raises(SonarAPIError) as exc_info:
        client.get_system_status()
    assert "my-super-secret-token" not in str(exc_info.value)


def test_normalize_sonar_issue_classic_and_mqr_impacts():
    assert normalize_component_path("proj:demo\\demo_app\\views.py", "proj") == "demo/demo_app/views.py"

    classic = normalize_sonar_issue(
        {
            "key": "k1",
            "rule": "python:S3649",
            "severity": "CRITICAL",
            "type": "VULNERABILITY",
            "component": "proj:demo/demo_app/views.py",
            "line": 42,
            "message": "Potential SQL injection",
            "status": "OPEN",
        },
        "proj",
    )
    assert classic["tool"] == "sonarqube"
    assert classic["severity"] == "HIGH"
    assert classic["type"] == "VULNERABILITY"
    assert classic["file_path"] == "demo/demo_app/views.py"
    assert classic["line"] == 42

    mqr = normalize_sonar_issue(
        {
            "key": "k2",
            "rule": "python:S4790",
            "component": "proj:demo/auth.py",
            "textRange": {"startLine": 15, "endLine": 15},
            "message": "Make sure this weak hash algorithm is not used",
            "impacts": [{"softwareQuality": "SECURITY", "severity": "HIGH"}],
        },
        "proj",
        is_hotspot=True,
    )
    assert mqr["severity"] == "HIGH"
    assert mqr["type"] == "SECURITY_HOTSPOT"
    assert mqr["line"] == 15


def test_run_sonar_analysis_community_vs_developer_and_redacted_error(tmp_path, monkeypatch):
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    scanner = tmp_path / "sonar-scanner.bat"
    scanner.write_text("@echo off\n", encoding="utf-8")
    cfg = SonarConfig(
        host_url="http://localhost:9000",
        token="squ_secret_9999",
        project_key="student-mgmt",
        scanner_path=str(scanner),
        timeout=60,
        poll_interval=0.01,
    )

    monkeypatch.setattr(
        SonarQubeClient,
        "get_server_capabilities",
        lambda self: {"status": "UP", "version": "26.9.0", "edition": "community", "supports_pr_analysis": False},
    )
    monkeypatch.setattr(SonarQubeClient, "validate_authentication", lambda self: True)
    monkeypatch.setattr(SonarQubeClient, "ensure_project_exists", lambda self, k, n=None: None)
    monkeypatch.setattr(SonarQubeClient, "wait_for_ce_task", lambda self, tid, **kw: {"status": "SUCCESS"})
    monkeypatch.setattr(
        SonarQubeClient,
        "fetch_issues",
        lambda self, k, pull_request_id=None: [
            {
                "key": "iss-1",
                "rule": "python:S3649",
                "severity": "CRITICAL",
                "type": "VULNERABILITY",
                "component": f"{k}:demo/views.py",
                "line": 12,
                "message": "SQL injection",
            }
        ],
    )
    monkeypatch.setattr(SonarQubeClient, "fetch_hotspots", lambda self, k, pull_request_id=None: [])

    seen_commands = []

    def _fake_subprocess_run(command, **kwargs):
        seen_commands.append((command, kwargs["env"].get("SONAR_TOKEN")))
        work_arg = next(arg for arg in command if arg.startswith("-Dsonar.working.directory="))
        work_dir = Path(work_arg.split("=", 1)[1])
        (work_dir / "report-task.txt").write_text("ceTaskId=ce-1\n", encoding="utf-8")
        return subprocess.CompletedProcess(command, 0, stdout="EXECUTION SUCCESS", stderr="")

    monkeypatch.setattr(sonar_analyzer.subprocess, "run", _fake_subprocess_run)

    report = run_sonar_analysis(
        repo_dir,
        config=cfg,
        branch_name="feature",
        base_branch="main",
        pull_request_id="3",
    )
    assert report["success"] is True
    assert report["native_pr_analysis"] is False
    assert report["finding_count"] == 1
    cmd_args, env_token = seen_commands[0]
    assert env_token == "squ_secret_9999"
    assert not any("squ_secret_9999" in arg for arg in cmd_args)
    assert not any("sonar.pullrequest.key" in arg for arg in cmd_args)

    # Scanner failure must redact token if echoed in output
    def _failing_run(command, **kwargs):
        return subprocess.CompletedProcess(command, 1, stdout="", stderr="Error with squ_secret_9999")

    monkeypatch.setattr(sonar_analyzer.subprocess, "run", _failing_run)
    with pytest.raises(SonarExecutionError) as exc_info:
        run_sonar_analysis(repo_dir, config=cfg)
    assert "squ_secret_9999" not in str(exc_info.value)


def test_checkout_pr_repository_clones_and_cleans_readonly_files(tmp_path, monkeypatch):
    provider = SimpleNamespace(
        workspace_slug="demo2",
        repo_slug="student-management",
        pr_num=3,
        pr=SimpleNamespace(
            source_ref_name="refs/heads/feature",
            target_ref_name="refs/heads/main",
            last_merge_source_commit=SimpleNamespace(commit_id="abc123"),
            last_merge_target_commit=SimpleNamespace(commit_id="def456"),
        ),
        _get_repo=lambda: SimpleNamespace(remote_url="https://user@dev.azure.com/org/demo2/_git/student-management"),
        get_owning_namespace=lambda: "org",
    )
    assert derive_project_key_from_provider(provider) == "org-demo2-student-management"

    git_calls = []

    def _fake_git(args, **kwargs):
        git_calls.append((args, kwargs))
        if args[0] == "clone":
            target = Path(args[-1])
            git_dir = target / ".git" / "objects" / "pack"
            git_dir.mkdir(parents=True)
            ro_file = git_dir / "pack-123.idx"
            ro_file.write_text("pack", encoding="utf-8")
            os.chmod(ro_file, stat.S_IREAD)
        return subprocess.CompletedProcess(args, 0, stdout="", stderr="")

    monkeypatch.setattr(sonar_analyzer, "_run_git", _fake_git)

    with checkout_pr_repository(provider) as info:
        repo_path = info["repo_path"]
        assert info["is_temporary"] is True
        assert info["source_branch"] == "feature"
        assert info["target_branch"] == "main"
        assert repo_path.is_dir()

    assert not repo_path.parent.exists()
    assert git_calls[0][1]["origin_url"] == "https://dev.azure.com/org/demo2/_git/student-management"


def test_filter_sonar_findings_for_pr_separates_new_from_preexisting():
    patch = (
        "@@ -10,3 +10,5 @@ def existing_fn():\n"
        "     x = 1\n"
        "+    cursor.execute(f'SELECT * FROM t WHERE id={uid}')\n"
        "+    pw = 'hardcoded123'\n"
        "     return x\n"
    )
    diff_files = [
        FilePatchInfo("", "", patch=patch, filename="/demo/demo_app/views.py", edit_type=EDIT_TYPE.MODIFIED),
        FilePatchInfo(
            "", "", patch="@@ -0,0 +1,2 @@\n+import md5\n", filename="/demo/new_file.py", edit_type=EDIT_TYPE.ADDED
        ),
    ]
    changed_map = extract_changed_line_map(diff_files)
    assert changed_map["demo/demo_app/views.py"]["changed_lines"] == {11, 12}

    sonar_findings = [
        {
            "tool": "sonarqube",
            "rule_id": "python:S3649",
            "severity": "HIGH",
            "message": "SQL injection",
            "file_path": "demo/demo_app/views.py",
            "line": 11,
            "type": "VULNERABILITY",
        },
        {
            "tool": "sonarqube",
            "rule_id": "python:S1481",
            "severity": "LOW",
            "message": "Preexisting unused var",
            "file_path": "demo/demo_app/views.py",
            "line": 3,
            "type": "CODE_SMELL",
        },
        {
            "tool": "sonarqube",
            "rule_id": "python:S4790",
            "severity": "HIGH",
            "message": "Weak hash",
            "file_path": "demo/new_file.py",
            "line": 1,
            "type": "SECURITY_HOTSPOT",
        },
        {
            "tool": "sonarqube",
            "rule_id": "python:S100",
            "severity": "LOW",
            "message": "Other untouched file issue",
            "file_path": "demo/untouched.py",
            "line": 9,
            "type": "CODE_SMELL",
        },
    ]

    result = filter_sonar_findings_for_pr(sonar_findings, diff_files)
    assert [f["rule_id"] for f in result["relevant_findings"]] == ["python:S3649", "python:S4790"]
    assert [f["rule_id"] for f in result["preexisting_findings"]] == ["python:S1481", "python:S100"]


def test_combine_and_format_deduplicates_and_caps():
    semgrep_report = {
        "success": True,
        "findings": [
            {
                "rule_id": "python.lang.security.audit.formatted-sql-query",
                "file_path": "demo/views.py",
                "start_line": 11,
                "end_line": 11,
                "severity": "ERROR",
                "message": "Formatted SQL query detected",
                "metadata": {"category": "security"},
            }
        ],
    }
    sonar_report = {
        "success": True,
        "relevant_findings": [
            {
                "tool": "sonarqube",
                "rule_id": "python:S3649",
                "file_path": "demo/views.py",
                "line": 11,
                "end_line": 11,
                "severity": "HIGH",
                "type": "VULNERABILITY",
                "message": "Potential SQL injection vulnerability",
            },
            {
                "tool": "sonarqube",
                "rule_id": "python:S2068",
                "file_path": "demo/views.py",
                "line": 25,
                "end_line": 25,
                "severity": "HIGH",
                "type": "VULNERABILITY",
                "message": "Hardcoded password detected",
            },
        ],
        "preexisting_count": 4,
    }

    combined = combine_static_analysis_findings(semgrep_report, sonar_report, max_findings=10)
    assert combined["total_unique_findings"] == 2
    assert set(combined["findings"][0]["detected_by"]) == {"semgrep", "sonarqube"}

    rendered = format_static_analysis_context(combined)
    assert "Semgrep=ok (1 findings)" in rendered
    assert "SonarQube=ok (2 PR-relevant, 4 pre-existing omitted)" in rendered
    assert "demo/views.py:11" in rendered
    assert "demo/views.py:25" in rendered


async def test_pr_reviewer_graceful_degradation_when_sonar_fails(monkeypatch):
    from pr_agent.commands import pr_reviewer as pr_reviewer_module
    from pr_agent.commands.pr_reviewer import PRReviewer

    provider = MagicMock()
    provider.is_supported.return_value = True
    provider.get_languages.return_value = {"Python": 100}
    provider.get_files.return_value = ["demo/views.py"]
    provider.get_commit_messages.return_value = ""
    provider.get_pr_description.return_value = ("desc", [])
    provider.get_diff_files.return_value = [
        FilePatchInfo(
            "", "x = 1\n", patch="@@ -1 +1 @@\n+x = 1\n", filename="/demo/views.py", edit_type=EDIT_TYPE.MODIFIED
        )
    ]

    monkeypatch.setattr(pr_reviewer_module, "get_git_provider_with_context", lambda _url: provider)
    monkeypatch.setattr(pr_reviewer_module, "get_main_pr_language", lambda _langs, _files: "Python")
    monkeypatch.setattr(
        pr_reviewer_module,
        "analyze_diff_files",
        lambda _dfs: {
            "success": True,
            "files_scanned": ["demo/views.py"],
            "finding_count": 1,
            "findings": [
                {
                    "rule_id": "python.test.rule",
                    "file_path": "demo/views.py",
                    "start_line": 1,
                    "end_line": 1,
                    "severity": "WARNING",
                    "message": "Semgrep test warning",
                    "metadata": {},
                }
            ],
        },
    )
    monkeypatch.setattr(
        pr_reviewer_module,
        "load_sonar_config",
        lambda **_kw: (_ for _ in ()).throw(SonarConfigurationError("SONAR_TOKEN is not configured")),
    )

    reviewer = PRReviewer(
        "https://dev.azure.com/org/proj/_git/repo/pullrequest/3",
        ai_handler=lambda: SimpleNamespace(main_pr_language=None),
    )
    await reviewer._run_static_analysis(provider.get_diff_files())

    assert reviewer.vars["semgrep_findings"]["finding_count"] == 1
    assert reviewer.vars["sonar_findings"]["success"] is False
    assert "SONAR_TOKEN is not configured" in reviewer.vars["sonar_findings"]["error"]
    assert reviewer.vars["combined_static_analysis_findings"]["semgrep_count"] == 1
    assert "SonarQube analysis failed" in reviewer.vars["static_analysis_context"]
    assert "Semgrep test warning" in reviewer.vars["static_analysis_context"]


def test_token_classification_sanitization_and_http_401_vs_403(monkeypatch):
    assert classify_token_type("squ_abc123") == "user_token"
    assert classify_token_type("sqp_abc123") == "project_analysis_token"
    assert classify_token_type("sqa_abc123") == "global_analysis_token"

    cfg = load_sonar_config(
        host_url="http://localhost:9000",
        token="  'Bearer squ_trimmed_999'  ",
        project_key="code-review-agent",
    )
    assert cfg.token == "squ_trimmed_999"

    client_401 = SonarQubeClient("http://localhost:9000", "squ_bad")
    monkeypatch.setattr(
        client_401._session,
        "request",
        lambda *a, **kw: _FakeResponse(
            401,
            {"errors": [{"msg": "Unauthorized"}]},
            text='{"errors":[{"msg":"Unauthorized"}]}',
        ),
    )
    with pytest.raises(SonarAuthenticationError, match="HTTP 401"):
        client_401.check_project_access("code-review-agent")

    client_sqp = SonarQubeClient("http://localhost:9000", "sqp_project_only")
    with pytest.raises(SonarAuthorizationError, match="User Token"):
        client_sqp.verify_api_credentials()


def test_ensure_project_exists_uses_components_show_without_admin_search(monkeypatch):
    client = SonarQubeClient("http://localhost:9000", "squ_user_token")
    called_paths = []

    def _fake_request(method, url, **kwargs):
        called_paths.append((method, url))
        if url.endswith("/api/components/show"):
            return _FakeResponse(200, {"component": {"key": "code-review-agent"}})
        raise AssertionError(f"Unexpected endpoint called: {url}")

    monkeypatch.setattr(client._session, "request", _fake_request)
    client.ensure_project_exists("code-review-agent")
    assert len(called_paths) == 1
    assert "/api/components/show" in called_paths[0][1]

    # Missing project (404) triggers POST /api/projects/create, and 403 there raises SonarAuthorizationError
    def _fake_missing(method, url, **kwargs):
        if url.endswith("/api/components/show"):
            return _FakeResponse(
                404,
                {"errors": [{"msg": "Component not found"}]},
                text='{"errors":[{"msg":"Component not found"}]}',
            )
        return _FakeResponse(
            403,
            {"errors": [{"msg": "Insufficient privileges"}]},
            text='{"errors":[{"msg":"Insufficient privileges"}]}',
        )

    monkeypatch.setattr(client._session, "request", _fake_missing)
    with pytest.raises(SonarAuthorizationError, match="Create Projects"):
        client.ensure_project_exists("missing-proj")


def test_diagnose_sonar_connection_distinguishes_auth_and_permissions(monkeypatch, tmp_path):
    empty_env = tmp_path / ".env"
    empty_env.write_text("", encoding="utf-8")
    monkeypatch.delenv("SONAR_TOKEN", raising=False)

    missing_diag = diagnose_sonar_connection(dotenv_path=empty_env)
    assert missing_diag["token_configured"] is False
    assert missing_diag["errors"]

    def _fake_session_req(self, method, url, **kwargs):
        if url.endswith("/api/system/status"):
            return _FakeResponse(200, {"status": "UP", "version": "26.12.0"})
        if url.endswith("/api/authentication/validate"):
            return _FakeResponse(200, {"valid": True})
        if url.endswith("/api/components/show"):
            return _FakeResponse(200, {"component": {"key": "code-review-agent"}})
        if url.endswith("/api/issues/search"):
            return _FakeResponse(200, {"issues": [], "paging": {"total": 0}})
        raise AssertionError(f"Unexpected URL: {url}")

    monkeypatch.setattr(sonar_analyzer.requests.Session, "request", _fake_session_req)
    ok_diag = diagnose_sonar_connection(
        host_url="http://localhost:9000",
        token="squ_valid_1234",
        project_key="code-review-agent",
        dotenv_path=empty_env,
    )
    assert ok_diag["server_reachable"] is True
    assert ok_diag["auth_valid"] is True
    assert ok_diag["project_accessible"] is True
    assert ok_diag["issues_api_accessible"] is True
    assert ok_diag["errors"] == []


def test_format_sonar_terminal_report_zero_and_nonzero():
    empty_txt = format_sonar_terminal_report({"project_key": "code-review-agent", "findings": []})
    assert empty_txt == "SonarQube analysis completed.\nNo issues found."

    report_txt = format_sonar_terminal_report(
        {
            "project_key": "code-review-agent",
            "findings": [
                {
                    "rule_id": "python:S3649",
                    "file_path": "demo/views.py",
                    "line": 42,
                    "raw_severity": "CRITICAL",
                    "severity": "HIGH",
                    "message": "SQL injection risk",
                },
                {
                    "rule_id": "python:S1481",
                    "file_path": "demo/views.py",
                    "line": 5,
                    "raw_severity": "MINOR",
                    "severity": "LOW",
                    "message": "Unused variable",
                },
            ],
        }
    )
    assert "Project: code-review-agent" in report_txt
    assert "Analysis Status: SUCCESS" in report_txt
    assert "Total Issues: 2" in report_txt
    assert "CRITICAL: 1" in report_txt
    assert "MINOR: 1" in report_txt
    assert "Rule: python:S3649" in report_txt
    assert "File: demo/views.py" in report_txt
