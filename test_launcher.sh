#!/usr/bin/env bash
# All package commands are shell-function doubles; no real package operation runs.
set -uo pipefail
source "$1"

ready=0
fail_install=0
check_environment() {
    problems=('模拟环境缺失')
    [[ $ready -eq 1 ]]
}
apt-get() {
    printf 'MOCK_APT %s\n' "$*"
    [[ $fail_install -eq 0 ]] || return 1
    if [[ $1 == install ]]; then ready=1; fi
    return 0
}
sudo() { "$@"; }

ready=1
output=$(prepare_environment </dev/null) || exit 1
[[ $output != *MOCK_APT* ]] || exit 1
printf 'PASS: healthy environment does not install\n'

ready=0
if output=$(prepare_environment <<< 'n'); then exit 1; fi
[[ $output != *MOCK_APT* ]] || exit 1
printf 'PASS: declining does not install\n'

if output=$(prepare_environment </dev/null); then exit 1; fi
[[ $output != *MOCK_APT* ]] || exit 1
printf 'PASS: EOF does not install\n'

output=$(prepare_environment <<< 'y') || exit 1
[[ $output == *'MOCK_APT update'* && $output == *'MOCK_APT install -y python3 curl openssl ca-certificates'* ]] || exit 1
printf 'PASS: accepting uses scoped package commands then rechecks\n'

fail_install=1
if output=$(prepare_environment <<< 'y'); then exit 1; fi
printf 'PASS: package-command failure stops startup\n'
