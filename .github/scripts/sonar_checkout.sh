#!/usr/bin/env bash
# JGit requires a SHA-1 repository to compute the PR diff. Keep GitHub's
# source revision for decoration and preserve the original history for blame.
set -euo pipefail

destination=$1
base=$2
git init -q --object-format=sha1 "$destination"
git update-ref refs/heads/pyloros-sonar-source HEAD
git fast-export refs/heads/pyloros-sonar-source "refs/remotes/origin/$base" |
    git -C "$destination" fast-import --quiet
git -C "$destination" checkout -q --detach refs/heads/pyloros-sonar-source
git -C "$destination" remote add origin "https://github.com/${GITHUB_REPOSITORY}.git"
