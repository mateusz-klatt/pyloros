"""Create or resume the draft for one verified GitHub Actions release bundle."""

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import HTTPRedirectHandler, Request, build_opener

from stage_prerelease import RELEASE_TARGETS, SEMVER_PATTERN, archive_name, sha256_file


REPOSITORY = "mateusz-klatt/pyloros"
API_ROOT = f"https://api.github.com/repos/{REPOSITORY}"
UPLOAD_ROOT = f"https://uploads.github.com/repos/{REPOSITORY}"
RETRYABLE_UPLOAD_ERRORS = {408, 500, 502, 503, 504}
GIT_COMMIT_PATTERN = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")


class RejectRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class GitHub:
    def __init__(self, token: str):
        self.headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        self.opener = build_opener(RejectRedirects())

    def request(self, method: str, url: str, data: bytes | None = None,
                content_type: str = "application/json"):
        headers = self.headers.copy()
        if data is not None:
            headers["Content-Type"] = content_type
        request = Request(url, data=data, headers=headers, method=method)
        with self.opener.open(request, timeout=60) as response:
            return None if response.status == 204 else json.load(response)


@dataclass(frozen=True)
class Asset:
    path: Path
    size: int
    digest: str


def load_assets(bundle: Path, version: str) -> dict[str, Asset]:
    expected_names = {archive_name(version, platform, arch) for platform, arch in RELEASE_TARGETS}
    expected_names.update({"checksums.txt", "checksums.txt.sigstore.json"})
    entries = {path.name: path for path in bundle.iterdir()}
    if entries.keys() != expected_names or any(path.is_symlink() or not path.is_file() for path in entries.values()):
        raise ValueError(f"Unexpected release bundle contents: {sorted(entries)}")
    return {
        name: Asset(path, path.stat().st_size, f"sha256:{sha256_file(path)}")
        for name, path in sorted(entries.items())
    }


def bundle_digest(assets: dict[str, Asset]) -> str:
    inventory = {name: {"digest": asset.digest, "size": asset.size} for name, asset in assets.items()}
    return hashlib.sha256(json.dumps(inventory, sort_keys=True).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class DraftIntent:
    tag: str
    commit: str
    prerelease: bool
    run_id: str
    digest: str

    @property
    def marker(self) -> str:
        return f"<!-- pyloros-release-run {self.run_id} bundle-sha256 {self.digest} -->"


def require_tag_absent(api: GitHub, tag: str) -> None:
    try:
        api.request("GET", f"{API_ROOT}/git/ref/tags/{quote(tag, safe='')}")
    except HTTPError as error:
        error.close()
        if error.code == 404:
            return
        raise
    raise ValueError(f"Refusing to upload: tag {tag} already exists")


def matching_releases(api: GitHub, tag: str) -> list[dict]:
    releases = []
    page = 1
    while True:
        batch = api.request("GET", f"{API_ROOT}/releases?per_page=100&page={page}")
        releases.extend(release for release in batch if release.get("tag_name") == tag)
        if len(batch) < 100:
            return releases
        page += 1


def verify_draft(release: dict, intent: DraftIntent) -> int:
    release_id = release.get("id")
    if (type(release_id) is not int or release_id <= 0 or release.get("draft") is not True
            or release.get("tag_name") != intent.tag or release.get("target_commitish") != intent.commit
            or release.get("prerelease") is not intent.prerelease
            or intent.marker not in (release.get("body") or "")):
        raise ValueError(f"Release {release_id} does not match the intended draft, run and bundle")
    return release_id


def open_draft(api: GitHub, intent: DraftIntent) -> int:
    require_tag_absent(api, intent.tag)
    existing = matching_releases(api, intent.tag)
    if len(existing) > 1:
        raise ValueError(f"Multiple releases already exist for {intent.tag}")
    if existing:
        return verify_draft(existing[0], intent)

    payload = {
        "tag_name": intent.tag,
        "target_commitish": intent.commit,
        "name": intent.tag,
        "body": f"{intent.marker}\n\n",
        "draft": True,
        "prerelease": intent.prerelease,
        "generate_release_notes": True,
    }
    return verify_draft(api.request("POST", f"{API_ROOT}/releases", json.dumps(payload).encode()), intent)


def read_draft_assets(api: GitHub, release_id: int, intent: DraftIntent,
                      assets: dict[str, Asset]) -> dict[str, dict]:
    release = api.request("GET", f"{API_ROOT}/releases/{release_id}")
    if verify_draft(release, intent) != release_id:
        raise ValueError(f"Unexpected release returned for draft {release_id}")
    remote_assets = release["assets"]
    by_name = {asset["name"]: asset for asset in remote_assets}
    if len(by_name) != len(remote_assets) or not by_name.keys() <= assets.keys():
        raise ValueError(f"Draft {release_id} contains duplicate or unexpected assets")
    for name, remote_asset in by_name.items():
        if remote_asset.get("state") != "starter" or remote_asset.get("size") != 0:
            verify_uploaded(remote_asset, assets[name])
    return by_name


def verify_uploaded(remote_asset: dict, asset: Asset) -> None:
    if (remote_asset.get("name") != asset.path.name or remote_asset.get("state") != "uploaded"
            or remote_asset.get("size") != asset.size or remote_asset.get("digest") != asset.digest):
        raise ValueError(f"Uploaded asset {asset.path.name} does not match the verified bundle")


def upload_asset(api: GitHub, release_id: int, intent: DraftIntent,
                 assets: dict[str, Asset], name: str) -> None:
    asset = assets[name]
    url = f"{UPLOAD_ROOT}/releases/{release_id}/assets?name={quote(name)}"
    for attempt in range(3):
        remote_asset = read_draft_assets(api, release_id, intent, assets).get(name)
        if remote_asset is not None:
            if remote_asset["state"] == "uploaded":
                return
            # GitHub can leave an empty starter after an ambiguous upload. An
            # uploaded asset stays in place even if its digest is unexpected.
            asset_id = remote_asset.get("id")
            if type(asset_id) is not int or asset_id <= 0:
                raise ValueError(f"Starter asset {name} has no valid ID")
            api.request("DELETE", f"{API_ROOT}/releases/assets/{asset_id}")

        try:
            uploaded = api.request("POST", url, asset.path.read_bytes(), "application/octet-stream")
        except HTTPError as error:
            error.close()
            if error.code not in RETRYABLE_UPLOAD_ERRORS:
                raise
        except (URLError, TimeoutError, ConnectionError):
            pass
        else:
            verify_uploaded(uploaded, asset)
            return
        time.sleep(2 ** attempt)

    remote_asset = read_draft_assets(api, release_id, intent, assets).get(name)
    if remote_asset is None or remote_asset.get("state") == "starter":
        raise ValueError(f"Upload of {name} did not complete on draft {release_id}; rerun the draft upload job")
    verify_uploaded(remote_asset, asset)


def upload_draft(api: GitHub, intent: DraftIntent, assets: dict[str, Asset]) -> int:
    release_id = open_draft(api, intent)
    for name in assets:
        upload_asset(api, release_id, intent, assets, name)
    require_tag_absent(api, intent.tag)
    remote_assets = read_draft_assets(api, release_id, intent, assets)
    if remote_assets.keys() != assets.keys():
        raise ValueError(f"Draft {release_id} is missing one or more verified assets")
    for name, asset in assets.items():
        verify_uploaded(remote_assets[name], asset)
    return release_id


def report_draft(release_id: int, intent: DraftIntent, assets: dict[str, Asset]) -> None:
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        output.write(f"release-id={release_id}\n")
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
        expected_assets = "\n".join(f"{name}  {asset.digest}" for name, asset in sorted(assets.items()))
        prerelease = "true" if intent.prerelease else "false"
        summary.write(f"### Verified draft release {intent.tag}\n\n"
                      f"- Draft ID: `{release_id}`\n"
                      f"- Dispatched commit: `{intent.commit}`\n"
                      f"- Draft is a prerelease: **{'yes' if intent.prerelease else 'no'}**\n"
                      f"- Verified assets: {len(assets)}\n\n"
                      "Before publishing, check that the tag is absent, the metadata still matches "
                      "this draft, and the digest comparison produces no differences.\n\n"
                      "```sh\n"
                      f"git ls-remote origin 'refs/tags/{intent.tag}'\n"
                      f"gh api repos/{REPOSITORY}/releases/{release_id} "
                      "--jq '{draft, prerelease, tag_name, target_commitish}'\n"
                      f"diff -u - <(gh api --paginate repos/{REPOSITORY}/releases/{release_id}/assets "
                      "--jq '.[] | \"\\(.name)  \\(.digest)\"' | LC_ALL=C sort) <<'EOF'\n"
                      f"{expected_assets}\n"
                      "EOF\n"
                      "```\n\n"
                      "Publish the verified draft when ready.\n\n"
                      "```sh\n"
                      f"gh api -X PATCH repos/{REPOSITORY}/releases/{release_id} -F draft=false "
                      f"-F prerelease={prerelease} -f tag_name={intent.tag} -f target_commitish={intent.commit}\n"
                      "```\n")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--digest-only", action="store_true")
    args = parser.parse_args()
    version = os.environ["RELEASE_VERSION"]
    if not SEMVER_PATTERN.fullmatch(version):
        raise ValueError("Invalid release version")
    assets = load_assets(args.bundle, version)
    digest = bundle_digest(assets)
    if args.digest_only:
        print(digest)
        return

    tag = os.environ["RELEASE_TAG"]
    commit = os.environ["GITHUB_SHA"]
    prerelease = os.environ["RELEASE_PRERELEASE"]
    run_id = os.environ["GITHUB_RUN_ID"]
    if (os.environ["GITHUB_REPOSITORY"] != REPOSITORY or os.environ["GITHUB_REF"] != "refs/heads/master"
            or os.environ["GITHUB_EVENT_NAME"] != "workflow_dispatch" or tag != f"v{version}"
            or not GIT_COMMIT_PATTERN.fullmatch(commit) or not run_id.isascii() or not run_id.isdecimal()
            or prerelease not in {"true", "false"} or ("-" in version and prerelease != "true")):
        raise ValueError("Invalid release context")
    if digest != os.environ["RELEASE_BUNDLE_SHA256"]:
        raise ValueError("Downloaded release bundle does not match the verified bundle digest")

    intent = DraftIntent(tag, commit, prerelease == "true", run_id, digest)
    try:
        release_id = upload_draft(GitHub(os.environ["GITHUB_TOKEN"]), intent, assets)
    except (ValueError, HTTPError, URLError, TimeoutError, ConnectionError) as error:
        sys.exit(f"Draft upload stopped: {error}. Rerun only the draft upload job from the same workflow run.")
    report_draft(release_id, intent, assets)


if __name__ == "__main__":
    main()
