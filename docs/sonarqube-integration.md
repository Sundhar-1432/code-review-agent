# Local SonarQube Integration Guide

PR-Agent integrates a locally hosted **SonarQube** server alongside **Semgrep** and the local **Ollama (`qwen2.5-coder:7b`)** reviewer so a single `/review` command performs both fast diff-level pattern checks and full-repository static analysis.

---

## 1. Local SonarQube Setup (Docker)

Run SonarQube Community Build locally on port `9000` with persistent volumes:

```powershell
docker run -d --name sonarqube `
  -p 9000:9000 `
  -v sonarqube_data:/opt/sonarqube/data `
  -v sonarqube_extensions:/opt/sonarqube/extensions `
  -v sonarqube_logs:/opt/sonarqube/logs `
  sonarqube:community
```

If an existing `sonarqube` container is already present, start it instead of recreating it:

```powershell
docker start sonarqube
```

## 2. Starting and Verifying the Server

Wait ~30–60 seconds after starting the container, then verify that SonarQube reports `"status": "UP"`:

```powershell
Invoke-RestMethod http://localhost:9000/api/system/status
```

Expected response:

```json
{
  "id": "...",
  "version": "26.9.0.129388",
  "status": "UP"
}
```

## 3. Installing SonarScanner CLI

1. Download **SonarScanner CLI** for Windows (x64) from SonarSource and extract it (for example to `D:\SonarScanner\sonar-scanner-8.1.0.6389-windows-x64`).
2. Add the `bin` directory to your `PATH` or set `SONAR_SCANNER_PATH`.
3. Verify installation:

```powershell
where.exe sonar-scanner
sonar-scanner --version
```

## 4. Creating a SonarQube Project

PR-Agent automatically ensures the target project exists via `/api/projects/create` when the token has project-creation permissions. You can also create it manually in the SonarQube UI:

1. Open `http://localhost:9000` and sign in.
2. Go to **Projects -> Create Project -> Manually**.
3. Enter a **Project key** (for example `svssundhar143-demo2-student-management` or your `SONAR_PROJECT_KEY`) and **Display name**.

## 5. Generating an Authentication Token

1. Open `http://localhost:9000/account/security` (or **My Account -> Security**).
2. Under **Generate Tokens**, enter a token name (e.g. `pr-agent-local`), choose **User Token** (`squ_...`), and set an expiration.
   - **Important**: Do **not** use a **Project Analysis Token (`sqp_...`)** or **Global Analysis Token (`sqa_...`)**. SonarQube allows analysis-only tokens to submit scans via `sonar-scanner`, but rejects them with **HTTP 403 Forbidden** when PR-Agent queries `/api/components/show`, `/api/issues/search`, and `/api/hotspots/search`.
   - Ensure the user account owns **Browse** and **Execute Analysis** permissions on the target project (plus **Create Projects** if PR-Agent should auto-create new project keys).
3. Click **Generate** and copy the token immediately. Never commit tokens to Git.

## 6. Configuring Environment Variables

Copy `.env.example` to `.env` (already listed in `.gitignore`) or export the variables in your PowerShell session:

```env
SONAR_HOST_URL=http://localhost:9000
SONAR_TOKEN=your_local_sonarqube_token
SONAR_PROJECT_KEY=your_project_key
SONAR_SCANNER_PATH=D:\SonarScanner\sonar-scanner-8.1.0.6389-windows-x64\bin\sonar-scanner.bat
SONAR_TIMEOUT=600
```

In PowerShell for the current session:

```powershell
$env:SONAR_HOST_URL = "http://localhost:9000"
$env:SONAR_TOKEN = "<your-token>"
$env:SONAR_PROJECT_KEY = "<your-project-key>"
$env:SONAR_SCANNER_PATH = "D:\SonarScanner\sonar-scanner-8.1.0.6389-windows-x64\bin\sonar-scanner.bat"
$env:SONAR_TIMEOUT = "600"
```

Alternatively, host-side defaults live under `[sonar]` in `pr_agent/settings/configuration.toml`, and secrets may be stored in the gitignored `pr_agent/settings/.secrets.toml`:

```toml
[sonar]
host_url = "http://localhost:9000"
token = "<your-token>"
```

## 7. Running Standalone Diagnostics & Analysis

First verify connectivity, token type, authentication, and project/issues permissions without exposing your token:

```powershell
$env:PYTHONPATH = "."
uv run python -m pr_agent.algo.sonar_analyzer --check-auth --project-key code-review-agent
```

Test SonarQube scanning directly against any local directory:

```powershell
$env:PYTHONPATH = "."
uv run python -m pr_agent.algo.sonar_analyzer --path C:\path\to\repo --project-key code-review-agent
```

This runs `sonar-scanner`, parses `report-task.txt`, polls `/api/ce/task`, fetches paginated `/api/issues/search` and `/api/hotspots/search` results, and prints the SonarQube summary and findings.

## 8. Running the Complete PR-Agent Review

Execute `/review` against an Azure DevOps PR:

```powershell
uv run pr-agent --pr_url "https://dev.azure.com/svssundhar143/demo2/_git/student-management/pullrequest/3" review
```

Execution sequence:

1. Fetch Azure DevOps PR metadata and PR diff (`FilePatchInfo`).
2. Run Semgrep on the updated PR files.
3. Clone/checkout the PR source branch into a temporary workspace using transient git auth headers.
4. Run SonarScanner against the complete repository checkout and submit to SonarQube.
5. Poll the SonarQube Compute Engine task until completion (`SUCCESS`, `FAILED`, or `CANCELED`).
6. Retrieve issues and security hotspots via SonarQube's paginated Web API.
7. Filter findings to PR-changed files and changed diff lines (excluding pre-existing untouched issues on Community Build, which lacks native `sonar.pullrequest.*` analysis).
8. Normalize, deduplicate, prioritize, and cap Semgrep + SonarQube findings.
9. Pass the combined static-analysis context and PR diff to `ollama/qwen2.5-coder:7b`.
10. Publish the final review to Azure DevOps.

If SonarQube fails and `sonar.graceful_degradation = true` (default), PR-Agent logs the exact error, preserves Semgrep findings, notes that SonarQube failed, and still completes the review.

## 9. Understanding the Findings

Normalized findings follow a shared structure:

- `tool`: `"sonarqube"` or `"semgrep"` (plus `detected_by` when both flag the same location/category).
- `rule_id`: Tool rule identifier (e.g. `python:S3649`, `python:S2068`).
- `severity`: Normalized `HIGH`, `MEDIUM`, `LOW`, or `INFO`.
- `type`: `VULNERABILITY`, `SECURITY_HOTSPOT`, `BUG`, or `CODE_SMELL`.
- `file_path`, `line`, `end_line`: Normalized POSIX path and source line range.
- `is_new_in_pr`: `true` for findings in newly added files or within changed PR diff hunks; pre-existing issues elsewhere in the repo are excluded from LLM review context.

## 10. Troubleshooting Common Failures

- **Connection refused on `localhost:9000`**: Check `docker ps -a` and run `docker start sonarqube`. Wait up to 60s for Compute Engine startup.
- **HTTP 401 Unauthorized**: Verify `SONAR_TOKEN` is set, active, and not expired. Note that `pr_agent/config_loader.py` has `load_dotenv=False`, while `sonar_analyzer.py` reads `.env` directly for `SONAR_*` keys.
- **HTTP 403 Forbidden**: Usually caused by using a **Project Analysis Token (`sqp_...`)** or **Global Analysis Token (`sqa_...`)** instead of a **User Token (`squ_...`)**, or missing **Browse** / **Execute Analysis** permissions on `SONAR_PROJECT_KEY`. Run `--check-auth` to see the exact failing stage and token type. Note that PR-Agent uses `/api/components/show` (project Browse permission) rather than the admin-only `/api/projects/search` endpoint.
- **Scanner not found**: Confirm `SONAR_SCANNER_PATH` points to `sonar-scanner.bat` or `sonar-scanner` is on `PATH`.
- **Unsupported `sonar.pullrequest.*` parameters**: SonarQube Community Build does not support native branch/PR parameters. PR-Agent detects the server edition via `/api/navigation/global` and automatically uses full-project analysis + PR diff-line filtering on Community Build.
- **Windows git cleanup `PermissionError`**: `.git/objects/pack/*` files are read-only on Windows; PR-Agent clears read-only attributes automatically when cleaning up temporary clones.
- **LLM context overflow**: `sonar.max_findings_for_llm` (default `25`) and character bounds keep combined findings compact for local 8K-context Ollama models.

## 11. Configuring a Fresh Developer Machine

1. Install Python >= 3.12, `uv`, Git, Docker Desktop, Ollama (`ollama pull qwen2.5-coder:7b`), and SonarScanner CLI.
2. Run `uv sync` in the repository root.
3. Start SonarQube (`docker start sonarqube` or `docker run ...`), sign in at `http://localhost:9000`, and generate a token.
4. Copy `.env.example` to `.env` and fill in `SONAR_TOKEN` (and configure `pr_agent/settings/.secrets.toml` with your Azure DevOps `org`/`pat` and `ollama.api_base`).
5. Run unit tests: `$env:PYTHONPATH = "."; uv run pytest tests/unittest/test_sonar_analyzer.py -q`.
6. Run a full PR review with `uv run pr-agent --pr_url "<PR_URL>" review`.
