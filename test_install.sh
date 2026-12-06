#!/usr/bin/env bash
# Exercise the downloader without network requests or package changes.
set -uo pipefail
source "$1"

download() {
    if [[ $1 == */reality-neighbor-scan.sh ]]; then
        cat > "$2" <<'LAUNCHER'
#!/usr/bin/env bash
printf 'STAGING:%s\n' "${BASH_SOURCE[0]%/*}"
printf 'ARGS:%s\n' "$*"
IFS= read -r answer
printf 'INPUT:%s\n' "$answer"
LAUNCHER
    else
        printf '# Test payload\n' > "$2"
    fi
}

output=$(main --max 600 --cn-top 20 <<< 'n') || exit 1
[[ $output == *'ARGS:--max 600 --cn-top 20'* && $output == *'INPUT:n'* ]] || exit 1
staging=$(printf '%s\n' "$output" | sed -n 's/^STAGING://p')
[[ -n $staging && ! -e $staging ]] || exit 1
printf 'PASS: forwards arguments and stdin; removes downloaded files\n'

download() {
    printf 'STAGING:%s\n' "${2%/*}"
    return 1
}
if output=$(main --check-env 2>/dev/null); then exit 1; fi
[[ $output != *ARGS:* ]] || exit 1
staging=$(printf '%s\n' "$output" | sed -n 's/^STAGING://p')
[[ -n $staging && ! -e $staging ]] || exit 1
printf 'PASS: failed download does not run; temporary directory cleaned\n'
