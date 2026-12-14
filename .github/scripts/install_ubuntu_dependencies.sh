#!/usr/bin/env bash
set -euo pipefail

# These workflow packages come from the runner's signed Ubuntu archive.
# Optional third-party feeds must not block their installation.
ubuntu_sources=/etc/apt/sources.list.d/ubuntu.sources
if [[ ! -r "$ubuntu_sources" ]]; then
    printf 'Ubuntu archive configuration is unavailable at %s\n' "$ubuntu_sources" >&2
    exit 1
fi

apt_get=(apt-get)
if (( EUID != 0 )); then
    apt_get=(sudo apt-get)
fi
apt_options=(
    -o "Dir::Etc::sourcelist=$ubuntu_sources"
    -o 'Dir::Etc::sourceparts=-'
    -o 'Acquire::Retries=3'
)

"${apt_get[@]}" "${apt_options[@]}" -o 'APT::Update::Error-Mode=any' update
"${apt_get[@]}" "${apt_options[@]}" install -y --no-install-recommends "$@"
