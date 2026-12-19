#!/usr/bin/env python3
"""Verify that the CI workflow completed successfully on the exact release commit."""

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_API_BASE = "https://api.github.com"
DEFAULT_BRANCH = "master"
DEFAULT_WORKFLOW_FILE = "ci.yml"
DEFAULT_WORKFLOW_PATH = ".github/workflows/ci.yml"
REQUIRED_CI_JOBS = frozenset(
    {
        "coverage (linux)",
        "coverage (macos)",
        "coverage (windows)",
        "asan-ubsan (linux)",
        "tsan (linux)",
        "sonar",
    }
)
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")
WORKFLOW_FILE_RE = re.compile(r"^[A-Za-z0-9_.-]+\.ya?ml$")
HTTP_TIMEOUT_SECONDS = 30
PER_PAGE = 100
MAX_PAGES = 20
USER_AGENT = "pyloros-release-ci-gate"


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError(f"Unexpected HTTP {code} redirect from {req.full_url}")


def _github_get_json(url: str, token: str, *, timeout: int = HTTP_TIMEOUT_SECONDS) -> dict:
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": USER_AGENT,
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers, method="GET")
    opener = urllib.request.build_opener(_NoRedirectHandler())
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = resp.status
            body = resp.read()
    except urllib.error.HTTPError as err:
        with err:
            detail = err.read().decode("utf-8", errors="replace").strip()[:300]
        raise ValueError(f"GitHub API returned HTTP {err.code} for {url}: {detail}") from err

    if status != 200:
        raise ValueError(f"GitHub API returned unexpected HTTP {status} for {url}")
    payload = json.loads(body.decode("utf-8"))
    if not isinstance(payload, dict):
        raise ValueError(f"Expected JSON object from GitHub API for {url}")
    return payload


def _paginate(
    api_base: str,
    path: str,
    list_key: str,
    token: str,
    query: dict[str, str] | None = None,
) -> list[dict]:
    items: list[dict] = []
    base = api_base.rstrip("/")
    for page in range(1, MAX_PAGES + 1):
        params = dict(query or {})
        params["per_page"] = str(PER_PAGE)
        params["page"] = str(page)
        url = f"{base}{path}?{urllib.parse.urlencode(params)}"
        payload = _github_get_json(url, token)
        batch = payload.get(list_key)
        if not isinstance(batch, list):
            raise ValueError(f"GitHub API payload missing list field {list_key!r}")
        items.extend(batch)
        total = payload.get("total_count")
        if len(batch) < PER_PAGE or (isinstance(total, int) and len(items) >= total):
            return items
    raise ValueError(f"GitHub API pagination exceeded {MAX_PAGES} pages for {path}")


def _validate_inputs(repo: str, commit_sha: str, branch: str, workflow_file: str) -> None:
    if not REPO_RE.fullmatch(repo):
        raise ValueError(f"Invalid repository name: {repo!r}")
    if not COMMIT_SHA_RE.fullmatch(commit_sha):
        raise ValueError(f"Invalid commit SHA (expected 40- or 64-char lowercase hex): {commit_sha!r}")
    if not branch or any(ch.isspace() for ch in branch):
        raise ValueError(f"Invalid branch name: {branch!r}")
    if not WORKFLOW_FILE_RE.fullmatch(workflow_file):
        raise ValueError(f"Invalid workflow filename: {workflow_file!r}")


def _verify_run_jobs(
    jobs: list[dict],
    required_jobs: frozenset[str],
    run_id: int,
) -> list[str]:
    seen: dict[str, tuple[str, str]] = {}
    problems: list[str] = []
    for job in jobs:
        name = str(job.get("name", ""))
        status = str(job.get("status", ""))
        conclusion = str(job.get("conclusion", ""))
        if not name:
            problems.append("unnamed job entry")
            continue
        if name in seen:
            problems.append(f"duplicate job {name!r}")
            continue
        seen[name] = (status, conclusion)
        if status != "completed" or conclusion != "success":
            problems.append(f"{name!r} ({status}/{conclusion})")

    missing = sorted(required_jobs - set(seen))
    if missing:
        problems.append(f"missing required job(s): {', '.join(missing)}")
    if problems:
        raise ValueError(
            f"CI run {run_id} did not pass all required jobs: {'; '.join(problems)}"
        )
    return sorted(seen)


def verify_release_ci(
    repo: str,
    commit_sha: str,
    *,
    branch: str = DEFAULT_BRANCH,
    workflow_file: str = DEFAULT_WORKFLOW_FILE,
    workflow_path: str = DEFAULT_WORKFLOW_PATH,
    required_jobs: frozenset[str] = REQUIRED_CI_JOBS,
    api_base: str = DEFAULT_API_BASE,
    token: str = "",
) -> dict[str, object]:
    _validate_inputs(repo, commit_sha, branch, workflow_file)

    runs = _paginate(
        api_base,
        f"/repos/{repo}/actions/workflows/{urllib.parse.quote(workflow_file, safe='')}/runs",
        "workflow_runs",
        token,
        query={"head_sha": commit_sha, "branch": branch, "event": "push"},
    )
    matching = [
        run
        for run in runs
        if run.get("head_sha") == commit_sha
        and run.get("head_branch") == branch
        and run.get("event") == "push"
        and run.get("path") == workflow_path
    ]
    if not matching:
        raise ValueError(
            f"No push CI workflow run ({workflow_path}) found on {branch} for commit {commit_sha}. "
            "Wait for CI on master to complete before dispatching a release."
        )

    latest = max(
        matching,
        key=lambda run: (int(run.get("run_number", 0)), int(run.get("id", 0))),
    )
    run_id = int(latest["id"])
    run_number = int(latest.get("run_number", 0))
    status = str(latest.get("status", ""))
    conclusion = str(latest.get("conclusion", ""))
    if status != "completed":
        raise ValueError(
            f"Latest CI run {run_id} (#{run_number}) for commit {commit_sha} is still {status!r}. "
            "Wait for CI to finish before releasing."
        )
    if conclusion != "success":
        raise ValueError(
            f"Latest CI run {run_id} (#{run_number}) for commit {commit_sha} concluded with {conclusion!r}."
        )

    jobs = _paginate(
        api_base,
        f"/repos/{repo}/actions/runs/{run_id}/jobs",
        "jobs",
        token,
    )
    verified_jobs = _verify_run_jobs(jobs, required_jobs, run_id)
    return {
        "run_id": run_id,
        "run_number": run_number,
        "html_url": str(latest.get("html_url", "")),
        "verified_jobs": verified_jobs,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True, help="owner/name repository")
    parser.add_argument("--commit", required=True, help="Full release commit SHA (40 or 64 hex chars)")
    parser.add_argument("--branch", default=DEFAULT_BRANCH)
    parser.add_argument("--workflow-file", default=DEFAULT_WORKFLOW_FILE)
    parser.add_argument("--workflow-path", default=DEFAULT_WORKFLOW_PATH)
    parser.add_argument("--api-base", default=DEFAULT_API_BASE)
    args = parser.parse_args(argv)

    token = os.environ.get("GITHUB_TOKEN", "")
    try:
        result = verify_release_ci(
            args.repo,
            args.commit,
            branch=args.branch,
            workflow_file=args.workflow_file,
            workflow_path=args.workflow_path,
            api_base=args.api_base,
            token=token,
        )
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as err:
        sys.exit(f"release CI check: {err}")

    print(
        f"Verified green CI run {result['run_id']} (#{result['run_number']}) for "
        f"{args.commit}: {', '.join(result['verified_jobs'])}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
