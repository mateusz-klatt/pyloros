"""Unit tests for .github/scripts/check_release_ci.py."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import sys
import threading
import unittest
import urllib.parse

sys.path.insert(0, str(Path(__file__).parent))
import check_release_ci as crc


SHA256_COMMIT = "612d1e8a1b460b96ca60e62596b7fcdfa5efbbfa16490d456a7b09df1867870c"
REPO = "mateusz-klatt/pyloros"
ATTEMPT_JOBS_RE = re.compile(
    rf"^/repos/{re.escape(REPO)}/actions/runs/(\d+)/attempts/(\d+)/jobs$"
)


def _green_jobs() -> list[dict]:
    return [
        {"name": name, "status": "completed", "conclusion": "success"}
        for name in sorted(crc.REQUIRED_CI_JOBS)
    ]


def _make_run(
    run_id: int,
    run_number: int,
    *,
    run_attempt: int = 1,
    head_sha: str = SHA256_COMMIT,
    head_branch: str = "master",
    event: str = "push",
    path: str = crc.DEFAULT_WORKFLOW_PATH,
    status: str = "completed",
    conclusion: str | None = "success",
) -> dict:
    return {
        "id": run_id,
        "run_number": run_number,
        "run_attempt": run_attempt,
        "head_sha": head_sha,
        "head_branch": head_branch,
        "event": event,
        "path": path,
        "status": status,
        "conclusion": conclusion,
        "html_url": f"https://github.com/{REPO}/actions/runs/{run_id}",
    }


class _StubGitHubApi:
    def __init__(self, handler_cls):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        host, port = self.server.server_address
        self.base_url = f"http://{host}:{port}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


class CheckReleaseCiTest(unittest.TestCase):
    def _start_stub(self, state: dict) -> _StubGitHubApi:
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                state.setdefault("auth", []).append(self.headers.get("Authorization"))
                state.setdefault("ua", []).append(self.headers.get("User-Agent"))
                if state.get("redirect"):
                    self.send_response(302)
                    self.send_header("Location", "https://evil.example/steal")
                    self.end_headers()
                    return

                parsed = urllib.parse.urlparse(self.path)
                params = urllib.parse.parse_qs(parsed.query)
                page = int(params.get("page", ["1"])[0])
                per_page = int(params.get("per_page", ["100"])[0])

                if parsed.path == f"/repos/{REPO}/actions/workflows/ci.yml/runs":
                    if page == 1:
                        state["runs_calls"] = state.get("runs_calls", 0) + 1
                    runs_seq = state.get("runs_sequence")
                    if runs_seq is not None:
                        idx = min(state["runs_calls"] - 1, len(runs_seq) - 1)
                        runs = runs_seq[idx]
                    else:
                        runs = state["runs"]
                    start = (page - 1) * per_page
                    payload = {
                        "total_count": len(runs),
                        "workflow_runs": runs[start : start + per_page],
                    }
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(json.dumps(payload).encode("utf-8"))
                    return

                match = ATTEMPT_JOBS_RE.fullmatch(parsed.path)
                if match:
                    run_id = int(match.group(1))
                    attempt = int(match.group(2))
                    jobs = state["jobs"].get((run_id, attempt), [])
                    start = (page - 1) * per_page
                    payload = {
                        "total_count": len(jobs),
                        "jobs": jobs[start : start + per_page],
                    }
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(json.dumps(payload).encode("utf-8"))
                    return

                self.send_response(404)
                self.end_headers()

        stub = _StubGitHubApi(Handler)
        self.addCleanup(stub.close)
        return stub

    def test_accepts_green_master_push_ci_run_including_ref_qualified_path(self):
        state = {
            "runs": [
                _make_run(100, 10, conclusion="failure"),
                _make_run(
                    101,
                    11,
                    run_attempt=2,
                    path=".github/workflows/ci.yml@master",
                    conclusion="success",
                ),
                # Unrelated PR, branch, or other workflow path runs are ignored.
                _make_run(102, 12, event="pull_request", conclusion="failure"),
                _make_run(103, 13, head_branch="other", conclusion="failure"),
                _make_run(
                    104,
                    14,
                    path=".github/workflows/ci.yml.bak",
                    conclusion="failure",
                ),
            ],
            "jobs": {
                (101, 1): [
                    {"name": name, "status": "completed", "conclusion": "failure" if name == "sonar" else "success"}
                    for name in sorted(crc.REQUIRED_CI_JOBS)
                ],
                # Partial rerun ("Re-run failed jobs"): attempt 2 only re-executes sonar,
                # reusing the earlier green jobs from attempt 1.
                (101, 2): [{"name": "sonar", "status": "completed", "conclusion": "success"}],
            },
        }
        stub = self._start_stub(state)
        result = crc.verify_release_ci(
            REPO,
            SHA256_COMMIT,
            api_base=stub.base_url,
            allow_custom_api_base=True,
            token="test-tok",
        )
        self.assertEqual(result["run_id"], 101)
        self.assertEqual(result["run_number"], 11)
        self.assertEqual(result["run_attempt"], 2)
        self.assertEqual(set(result["verified_jobs"]), crc.REQUIRED_CI_JOBS)
        self.assertTrue(all(a == "Bearer test-tok" for a in state["auth"]))
        self.assertTrue(all(ua == crc.USER_AGENT for ua in state["ua"]))

        # Partial rerun that leaves an earlier failed job un-rerun still fails closed.
        state["jobs"][(101, 1)] = [
            {
                "name": name,
                "status": "completed",
                "conclusion": "failure" if name in ("sonar", "coverage (windows)") else "success",
            }
            for name in sorted(crc.REQUIRED_CI_JOBS)
        ]
        with self.assertRaisesRegex(ValueError, "coverage \\(windows\\).*failure"):
            crc.verify_release_ci(
                REPO,
                SHA256_COMMIT,
                api_base=stub.base_url,
                allow_custom_api_base=True,
                token="test-tok",
            )

    def test_rejects_missing_in_progress_or_latest_failed_ci_run(self):
        state = {"runs": [], "jobs": {}}
        stub = self._start_stub(state)

        with self.assertRaisesRegex(ValueError, "No push CI workflow run"):
            crc.verify_release_ci(
                REPO, SHA256_COMMIT, api_base=stub.base_url, allow_custom_api_base=True
            )

        state["runs"] = [_make_run(200, 20, status="in_progress", conclusion=None)]
        with self.assertRaisesRegex(ValueError, "is still 'in_progress'"):
            crc.verify_release_ci(
                REPO, SHA256_COMMIT, api_base=stub.base_url, allow_custom_api_base=True
            )

        # Even if an earlier run passed, a newer failed run on the same commit must block release.
        state["runs"] = [
            _make_run(201, 21, conclusion="success"),
            _make_run(202, 22, conclusion="failure"),
        ]
        state["jobs"] = {(201, 1): _green_jobs(), (202, 1): _green_jobs()}
        with self.assertRaisesRegex(ValueError, "concluded with 'failure'"):
            crc.verify_release_ci(
                REPO, SHA256_COMMIT, api_base=stub.base_url, allow_custom_api_base=True
            )

    def test_rejects_rerun_starting_between_run_and_job_reads(self):
        state = {
            "runs_sequence": [
                [_make_run(250, 25, run_attempt=1, status="completed", conclusion="success")],
                [_make_run(250, 25, run_attempt=2, status="in_progress", conclusion=None)],
            ],
            "jobs": {(250, 1): _green_jobs()},
        }
        stub = self._start_stub(state)
        with self.assertRaisesRegex(ValueError, "attempt 2.*is still 'in_progress'"):
            crc.verify_release_ci(
                REPO, SHA256_COMMIT, api_base=stub.base_url, allow_custom_api_base=True
            )

        state2 = {
            "runs_sequence": [
                [_make_run(251, 26, run_attempt=1, status="completed", conclusion="success")],
                [_make_run(251, 26, run_attempt=2, status="completed", conclusion="success")],
            ],
            "jobs": {(251, 1): _green_jobs()},
        }
        stub2 = self._start_stub(state2)
        with self.assertRaisesRegex(ValueError, "CI run changed during verification"):
            crc.verify_release_ci(
                REPO, SHA256_COMMIT, api_base=stub2.base_url, allow_custom_api_base=True
            )

    def test_rejects_missing_or_unsuccessful_jobs_and_redirects(self):
        jobs = [j for j in _green_jobs() if j["name"] != "sonar"]
        state = {"runs": [_make_run(301, 31)], "jobs": {(301, 1): jobs}}
        stub = self._start_stub(state)

        with self.assertRaisesRegex(ValueError, "missing required job\\(s\\): sonar"):
            crc.verify_release_ci(
                REPO, SHA256_COMMIT, api_base=stub.base_url, allow_custom_api_base=True
            )

        jobs_with_skipped = _green_jobs() + [
            {"name": "extra-check", "status": "completed", "conclusion": "skipped"}
        ]
        state["jobs"][(301, 1)] = jobs_with_skipped
        with self.assertRaisesRegex(ValueError, "extra-check"):
            crc.verify_release_ci(
                REPO, SHA256_COMMIT, api_base=stub.base_url, allow_custom_api_base=True
            )

        state["redirect"] = True
        with self.assertRaisesRegex(ValueError, "Unexpected HTTP 302 redirect"):
            crc.verify_release_ci(
                REPO,
                SHA256_COMMIT,
                api_base=stub.base_url,
                allow_custom_api_base=True,
                token="secret-tok",
            )

    def test_rejects_invalid_inputs_and_untrusted_api_origin(self):
        with self.assertRaisesRegex(ValueError, "Invalid commit SHA"):
            crc.verify_release_ci(REPO, "612d1e8a")
        with self.assertRaisesRegex(ValueError, "Invalid repository name"):
            crc.verify_release_ci("not-a-repo", SHA256_COMMIT)
        with self.assertRaisesRegex(ValueError, "Invalid workflow filename"):
            crc.verify_release_ci(REPO, SHA256_COMMIT, workflow_file="../evil.yml")
        with self.assertRaisesRegex(ValueError, "Refusing non-GitHub API origin"):
            crc.verify_release_ci(
                REPO, SHA256_COMMIT, api_base="https://evil.example", token="secret-tok"
            )
        with self.assertRaisesRegex(ValueError, "Refusing non-GitHub API origin"):
            crc.verify_release_ci(
                REPO, SHA256_COMMIT, api_base="http://api.github.com", token="secret-tok"
            )

    def test_paginates_workflow_runs(self):
        other_sha = "0" * 64
        runs = [_make_run(i, i, head_sha=other_sha) for i in range(1, 106)]
        runs.append(_make_run(500, 500, head_sha=SHA256_COMMIT))
        state = {"runs": runs, "jobs": {(500, 1): _green_jobs()}}
        stub = self._start_stub(state)

        result = crc.verify_release_ci(
            REPO, SHA256_COMMIT, api_base=stub.base_url, allow_custom_api_base=True
        )
        self.assertEqual(result["run_id"], 500)


if __name__ == "__main__":
    unittest.main()
