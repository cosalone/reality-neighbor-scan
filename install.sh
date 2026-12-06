#!/usr/bin/env bash
# Download one fixed version and preserve stdin for dependency confirmation.
set -uo pipefail

REPOSITORY='cosalone/reality-neighbor-scan'
RELEASE='v1.2.0'
BASE_URL="https://raw.githubusercontent.com/$REPOSITORY/$RELEASE"
work_dir=''

cleanup() {
    if [[ -n $work_dir && -d $work_dir && ! -L $work_dir ]]; then
        rm -f -- "$work_dir/reality-neighbor-scan.sh" "$work_dir/reality-neighbor-scan.py"
        rmdir -- "$work_dir" 2>/dev/null || true
    fi
}

download() {
    local url=$1 destination=$2
    if command -v curl >/dev/null 2>&1; then
        curl -fLsS --connect-timeout 10 --max-time 60 --retry 2 "$url" -o "$destination"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -T 60 -t 3 -O "$destination" "$url"
    else
        printf '下载需要 curl 或 wget，请先准备其中一个工具。\n' >&2
        return 1
    fi
}

main() {
    work_dir=$(mktemp -d "${TMPDIR:-/tmp}/reality-neighbor-launch.XXXXXXXX") || return 1
    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    local file
    for file in reality-neighbor-scan.sh reality-neighbor-scan.py; do
        if ! download "$BASE_URL/$file" "$work_dir/$file"; then
            printf '下载失败：%s\n' "$file" >&2
            return 1
        fi
        if [[ ! -s $work_dir/$file ]]; then
            printf '下载文件为空：%s\n' "$file" >&2
            return 1
        fi
    done
    bash -n "$work_dir/reality-neighbor-scan.sh" || return 1
    printf '已下载 REALITY 邻居域名检索 %s\n' "$RELEASE"
    bash "$work_dir/reality-neighbor-scan.sh" "$@"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    main "$@"
fi
