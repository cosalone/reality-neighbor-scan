#!/usr/bin/env bash
# Bootstrap the scanner; package changes require an explicit yes.
set -uo pipefail

check_environment() {
    problems=()
    if ! command -v python3 >/dev/null 2>&1; then
        problems+=('缺少 Python 3')
    elif ! python3 -c 'import sys,ssl; sys.exit(0 if sys.version_info >= (3,8) and ssl.HAS_TLSv1_3 else 1)' >/dev/null 2>&1; then
        problems+=('需要 Python 3.8+ 及支持 TLS 1.3 的 Python SSL 库')
    elif ! python3 -c 'import ssl; ctx=ssl.create_default_context(); assert ctx.get_ca_certs()' >/dev/null 2>&1; then
        problems+=('Python 未加载到可信根证书，需要检查 ca-certificates')
    fi
    if ! command -v curl >/dev/null 2>&1; then
        problems+=('缺少 curl')
    elif ! curl -V 2>/dev/null | grep -q 'HTTP2'; then
        problems+=('curl 缺少 HTTP/2 支持')
    fi
    if ! command -v openssl >/dev/null 2>&1; then
        problems+=('缺少 OpenSSL')
    elif [[ $(openssl s_client -help 2>&1) != *-groups* ]]; then
        problems+=('OpenSSL 缺少所需的 -groups 参数')
    fi
    [[ ${#problems[@]} -eq 0 ]]
}

prepare_environment() {
    if check_environment; then
        return 0
    fi
    printf '运行环境不符合要求：\n'
    printf '  - %s\n' "${problems[@]}"
    local manager='' answer=''
    local -a elevate=()
    for candidate in apt-get dnf yum apk; do
        if command -v "$candidate" >/dev/null 2>&1; then
            manager=$candidate
            break
        fi
    done
    if [[ -z $manager ]]; then
        printf '未找到支持的包管理器（apt-get/dnf/yum/apk），请手动准备运行环境。\n' >&2
        return 1
    fi
    if [[ $EUID -ne 0 ]]; then
        if ! command -v sudo >/dev/null 2>&1; then
            printf '补全环境需要 root 或 sudo 权限，请联系管理员安装依赖。\n' >&2
            return 1
        fi
        elevate=(sudo)
    fi
    printf '\n将通过 %s 安装或升级 python3、curl、openssl、ca-certificates；包管理器可能同步调整相关依赖。\n' "$manager"
    printf '不执行整个系统的全面升级。系统软件源版本过旧时，补全后仍可能不满足要求。\n'
    printf '是否自动安装/升级这些依赖？[y/N] '
    IFS= read -r answer || answer=''
    case "$answer" in
        y|Y|yes|YES) ;;
        *) printf '已取消环境补全，未执行安装或升级。\n'; return 1 ;;
    esac
    case "$manager" in
        apt-get)
            "${elevate[@]}" apt-get update || return 1
            "${elevate[@]}" apt-get install -y python3 curl openssl ca-certificates || return 1
            ;;
        dnf|yum)
            "${elevate[@]}" "$manager" install -y python3 curl openssl ca-certificates || return 1
            "${elevate[@]}" "$manager" upgrade -y python3 curl openssl ca-certificates || return 1
            ;;
        apk)
            "${elevate[@]}" apk add --upgrade python3 curl openssl ca-certificates || return 1
            ;;
    esac
    hash -r
    if ! check_environment; then
        printf '\n软件包操作已完成，但环境仍不满足要求：\n' >&2
        printf '  - %s\n' "${problems[@]}" >&2
        printf '请检查软件源、工具路径或系统版本，再重新运行。\n' >&2
        return 1
    fi
}

main() {
    local script_dir
    script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd) || return 1
    if [[ ! -f $script_dir/reality-neighbor-scan.py ]]; then
        printf '请把 reality-neighbor-scan.py 与本启动脚本放在同一目录。\n' >&2
        return 1
    fi
    # Help does not require a working Python environment.
    for argument in "$@"; do
        if [[ $argument == --help || $argument == -h ]]; then
            printf '用法：bash reality-neighbor-scan.sh [参数]\n默认检测 300 个候选，国内复核前 20 个。\n'
            printf '参数：--max 1..1000 --workers 1..16 --timeout 2..15 --cn-top 0..20\n'
            printf '      --no-cn --out 新目录 --check-env --version\n'
            printf '环境不符合时询问是否安装/升级依赖，默认不安装。\n'
            return 0
        fi
    done
    prepare_environment || return 1
    exec python3 -u "$script_dir/reality-neighbor-scan.py" "$@"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    main "$@"
fi
