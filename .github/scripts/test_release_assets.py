"""Exercise draft uploads and retries against an in-memory GitHub API."""

from contextlib import redirect_stdout
import copy
import hashlib
from http.client import IncompleteRead
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit

from release_assets import API_ROOT, REPOSITORY, UPLOAD_ROOT, DraftIntent, bundle_digest, load_assets, main, upload_draft
from stage_prerelease import release_archive_names


VERSION = "1.0.0-rc.1"
COMMIT = "a" * 64


class FakeGitHub:
    def __init__(self, tag=f"v{VERSION}"):
        self.tag = tag
        self.tag_exists = False
        self.release = None
        self.assets = {}
        self.uploads = []
        self.deletions = []
        self.creates = 0
        self.fail_next_upload = None
        self.fail_create_response = False
        self.strip_notes_separator = False

    def request(self, method, url, data=None, content_type="application/json"):
        if method == "GET" and url == f"{API_ROOT}/git/ref/tags/{self.tag}":
            if self.tag_exists:
                return {"ref": f"refs/tags/{self.tag}"}
            raise HTTPError(url, 404, "Missing tag", {}, None)
        if method == "GET" and url == f"{API_ROOT}/releases?per_page=100&page=1":
            return [] if self.release is None else [copy.deepcopy(self.release)]
        if method == "POST" and url == f"{API_ROOT}/releases":
            assert self.release is None
            self.creates += 1
            self.release = json.loads(data)
            self.release["id"] = 42
            if self.strip_notes_separator:
                self.release["body"] = self.release["body"].rstrip()
            self.release["body"] += "## What's Changed"
            if self.fail_create_response:
                raise TimeoutError("GitHub created the draft but the connection ended")
            return copy.deepcopy(self.release)
        if method == "GET" and url == f"{API_ROOT}/releases/42":
            return dict(self.release, assets=copy.deepcopy(list(self.assets.values())))
        if method == "DELETE" and url.startswith(f"{API_ROOT}/releases/assets/"):
            asset_id = int(url.rsplit("/", 1)[1])
            for name, asset in self.assets.items():
                if asset["id"] == asset_id:
                    self.deletions.append(name)
                    del self.assets[name]
                    return None
            raise AssertionError(f"Unknown asset ID {asset_id}")
        if method == "POST" and url.startswith(f"{UPLOAD_ROOT}/releases/42/assets?"):
            name, = parse_qs(urlsplit(url).query)["name"]
            assert self.release["draft"] and name not in self.assets
            assert content_type == "application/octet-stream"
            self.uploads.append(name)
            asset = {"id": 100 + len(self.uploads), "name": name, "state": "uploaded", "size": len(data),
                     "digest": f"sha256:{hashlib.sha256(data).hexdigest()}"}
            self.assets[name] = asset
            failure = self.fail_next_upload
            self.fail_next_upload = None
            if failure == "starter":
                asset.update(state="starter", size=0, digest=None)
                raise HTTPError(url, 502, "Upstream unavailable", {}, None)
            if isinstance(failure, Exception):
                raise failure
            if failure == "forbidden":
                del self.assets[name]
                raise HTTPError(url, 403, "Forbidden", {}, None)
            return copy.deepcopy(asset)
        raise AssertionError(f"Unexpected API call: {method} {url}")


class ReleaseAssetsTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.bundle = Path(temporary.name)
        for name in [*release_archive_names(VERSION), "checksums.txt", "checksums.txt.sigstore.json"]:
            (self.bundle / name).write_bytes(name.encode())
        self.assets = load_assets(self.bundle, VERSION)
        self.assertEqual(len(self.assets), 14)
        self.intent = DraftIntent(f"v{VERSION}", COMMIT, True, "123", bundle_digest(self.assets))
        self.api = FakeGitHub()

    def upload(self):
        with patch("release_assets.time.sleep"):
            return upload_draft(self.api, self.intent, self.assets)

    def release_environment(self, **overrides):
        return {
            "GITHUB_REPOSITORY": REPOSITORY,
            "GITHUB_REF": "refs/heads/master",
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "GITHUB_SHA": COMMIT,
            "GITHUB_RUN_ID": "123",
            "GITHUB_TOKEN": "fake-test-token",
            "RELEASE_TAG": f"v{VERSION}",
            "RELEASE_VERSION": VERSION,
            "RELEASE_PRERELEASE": "true",
            "RELEASE_BUNDLE_SHA256": self.intent.digest,
            **overrides,
        }

    def test_create_and_resume_a_verified_draft(self):
        self.assertEqual(self.upload(), 42)
        self.assertEqual(self.api.uploads, list(self.assets))
        self.assertEqual(self.api.release["target_commitish"], COMMIT)
        self.assertTrue(self.api.release["draft"])
        self.assertTrue(self.api.release["prerelease"])
        self.assertEqual(self.api.release["body"], f"{self.intent.marker}\n\n## What's Changed")
        self.assertEqual(self.upload(), 42)
        self.assertEqual(self.api.creates, 1)
        self.assertEqual(self.api.uploads, list(self.assets))

    def test_stable_release_is_created_as_an_unpublished_draft(self):
        version = "1.0.0"
        for path in self.bundle.iterdir():
            path.rename(self.bundle / path.name.replace(VERSION, version))
        self.assets = load_assets(self.bundle, version)
        self.intent = DraftIntent(f"v{version}", COMMIT, False, "123", bundle_digest(self.assets))
        self.api = FakeGitHub(self.intent.tag)
        self.assertEqual(self.upload(), 42)
        self.assertTrue(self.api.release["draft"])
        self.assertFalse(self.api.release["prerelease"])

    def test_retry_after_a_failed_upload_leaves_an_empty_starter(self):
        self.api.fail_next_upload = "starter"
        self.assertEqual(self.upload(), 42)
        first = next(iter(self.assets))
        self.assertEqual(self.api.deletions, [first])
        self.assertEqual(self.api.uploads, [first, *self.assets])

    def test_lost_response_does_not_repeat_a_committed_upload(self):
        for error in (TimeoutError("The response was lost"), IncompleteRead(b"{")):
            with self.subTest(error=error):
                self.api = FakeGitHub()
                self.api.fail_next_upload = error
                self.assertEqual(self.upload(), 42)
                self.assertEqual(self.api.uploads, list(self.assets))
                self.assertEqual(self.api.deletions, [])

    def test_interrupted_create_resumes_without_a_second_draft(self):
        self.api.fail_create_response = True
        with self.assertRaises(TimeoutError):
            self.upload()
        self.assertEqual(self.upload(), 42)
        self.assertEqual(self.api.creates, 1)

    def test_creation_and_resume_tolerate_notes_joined_to_marker(self):
        self.api.strip_notes_separator = True
        self.assertEqual(self.upload(), 42)
        self.assertEqual(self.api.release["body"], f"{self.intent.marker}## What's Changed")
        self.assertEqual(self.upload(), 42)
        self.assertEqual(self.api.creates, 1)

    def test_unrelated_or_published_release_never_receives_assets(self):
        self.assertEqual(self.upload(), 42)
        self.api.assets.clear()
        for field, value in (("target_commitish", "b" * 64), ("body", "Another run"),
                             ("draft", False), ("prerelease", False)):
            with self.subTest(field=field):
                original = self.api.release[field]
                self.api.release[field] = value
                with self.assertRaisesRegex(ValueError, "does not match the intended draft"):
                    self.upload()
                self.api.release[field] = original
        self.assertEqual(self.api.uploads, list(self.assets))
        self.assertEqual(self.api.deletions, [])

    def test_wrong_digest_or_unexpected_asset_is_not_replaced(self):
        self.assertEqual(self.upload(), 42)
        first = next(iter(self.assets))
        last = next(reversed(self.assets))
        del self.api.assets[first]
        self.api.assets[last]["digest"] = "sha256:" + "b" * 64
        with self.assertRaisesRegex(ValueError, "does not match the verified bundle"):
            self.upload()
        self.api.assets["extra.txt"] = {"name": "extra.txt"}
        with self.assertRaisesRegex(ValueError, "unexpected assets"):
            self.upload()
        self.assertEqual(self.api.uploads, list(self.assets))
        self.assertEqual(self.api.deletions, [])

    def test_existing_tag_blocks_draft_creation(self):
        self.api.tag_exists = True
        with self.assertRaisesRegex(ValueError, "tag .* already exists"):
            self.upload()
        self.assertEqual(self.api.creates, 0)

    def test_forbidden_upload_is_not_retried(self):
        self.api.fail_next_upload = "forbidden"
        with self.assertRaises(HTTPError) as error:
            self.upload()
        self.assertEqual(error.exception.code, 403)
        self.assertEqual(len(self.api.uploads), 1)

    def test_bundle_digest_changes_when_asset_changes(self):
        first = next(iter(self.assets.values()))
        first.path.write_bytes(b"corrupt bundle contents")
        reloaded = load_assets(self.bundle, VERSION)
        self.assertNotEqual(bundle_digest(reloaded), self.intent.digest)
        (self.bundle / "untracked").touch()
        with self.assertRaisesRegex(ValueError, "Unexpected release bundle contents"):
            load_assets(self.bundle, VERSION)

    def test_unverified_bundle_never_opens_the_release_api(self):
        environment = self.release_environment(RELEASE_BUNDLE_SHA256="0" * 64)
        with patch.dict(os.environ, environment, clear=True), patch.object(sys, "argv", ["draft", str(self.bundle)]):
            with patch("release_assets.GitHub") as api, self.assertRaisesRegex(ValueError, "bundle digest"):
                main()
            api.assert_not_called()

    def test_digest_only_prints_verified_bundle_digest_without_github_api(self):
        output = io.StringIO()
        with patch.dict(os.environ, {"RELEASE_VERSION": VERSION}, clear=True), redirect_stdout(output):
            with patch.object(sys, "argv", ["draft", "--digest-only", str(self.bundle)]):
                with patch("release_assets.GitHub") as api:
                    main()
                api.assert_not_called()
        self.assertEqual(output.getvalue().strip(), self.intent.digest)

    def test_upload_reports_exact_sha1_and_sha256_commits(self):
        for commit in ("a" * 40, COMMIT):
            with self.subTest(commit=commit), tempfile.TemporaryDirectory() as output_dir:
                output = Path(output_dir) / "output"
                summary = Path(output_dir) / "summary"
                environment = self.release_environment(GITHUB_SHA=commit, GITHUB_OUTPUT=str(output),
                                                       GITHUB_STEP_SUMMARY=str(summary))
                git_hub = FakeGitHub()
                with patch.dict(os.environ, environment, clear=True):
                    with patch.object(sys, "argv", ["draft", str(self.bundle)]):
                        with patch("release_assets.GitHub", return_value=git_hub):
                            main()
                self.assertEqual(git_hub.release["target_commitish"], commit)
                self.assertEqual(output.read_text(), "release-id=42\n")
                self.assertIn(commit, summary.read_text())
                self.assertIn("Draft is a prerelease: **yes**", summary.read_text())
                self.assertIn(f"gh api -X PATCH repos/{REPOSITORY}/releases/42 -F draft=false "
                              f"-F prerelease=true -f tag_name=v{VERSION} -f target_commitish={commit}",
                              summary.read_text())

    def test_invalid_commit_never_opens_the_release_api(self):
        for commit in ("a" * 39, "a" * 63, "g" * 64):
            with self.subTest(commit=commit), patch.dict(os.environ, self.release_environment(GITHUB_SHA=commit), clear=True):
                with patch.object(sys, "argv", ["draft", str(self.bundle)]):
                    with patch("release_assets.GitHub") as api, self.assertRaisesRegex(ValueError, "Invalid release context"):
                        main()
                    api.assert_not_called()


if __name__ == "__main__":
    unittest.main()
