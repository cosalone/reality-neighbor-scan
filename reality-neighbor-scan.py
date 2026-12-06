#!/usr/bin/env python3
"""REALITY neighbor discovery; Python 3.8+, curl HTTP2 and OpenSSL.

The companion launcher can install dependencies after explicit confirmation.

Workflow references (not executed or downloaded at runtime):
https://github.com/huawuhen/vless-vision-reality-ash
https://github.com/G1oow/Reality-ONE
https://github.com/XTLS/REALITY
"""

import argparse
import concurrent.futures
import csv
import datetime
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import statistics
import subprocess
import sys
import time
import unicodedata
import urllib.parse


VERSION = '1.2.0'
CF_NETWORKS = [ipaddress.ip_network(cidr) for cidr in (
    '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22',
    '103.31.4.0/22', '141.101.64.0/18', '108.162.192.0/18',
    '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22',
    '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
    '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22')]


def log(message):
    print(message, flush=True)


def run(command, timeout, input_text=None):
    environment = os.environ.copy()
    environment['LC_ALL'] = 'C'
    return subprocess.run(command, input=input_text, capture_output=True,
                          text=True, encoding='utf-8', errors='replace',
                          timeout=timeout, env=environment)


def request(url, payload=None, timeout=20):
    command = ['curl', '--noproxy', '*', '-4', '-sS', '--fail',
               '--connect-timeout', '6', '--max-time', str(timeout),
               '-A', 'reality-neighbor-scan/' + VERSION]
    if payload is not None:
        command += ['-H', 'Content-Type: application/json', '--data-binary', '@-']
    command.append(url)
    process = run(command, timeout + 3,
                  json.dumps(payload) if payload is not None else None)
    if process.returncode:
        raise RuntimeError(process.stderr.strip() or 'curl 请求失败')
    return process.stdout


def request_json(url, payload=None, timeout=20):
    return json.loads(request(url, payload, timeout))


def public_ipv4():
    errors = []
    for endpoint in ('https://api.ipify.org', 'https://ipv4.icanhazip.com',
                     'https://v4.ident.me'):
        try:
            address = ipaddress.ip_address(request(endpoint, timeout=8).strip())
            if address.version == 4 and address.is_global:
                return str(address)
        except (ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
            errors.append(str(error))
    raise RuntimeError('无法查询本机公网 IPv4：' + '; '.join(errors))


def network_profile(ip):
    url = 'https://stat.ripe.net/data/network-info/data.json?resource=' + ip
    raw = request_json(url)
    data = raw.get('data', {})
    prefix = ipaddress.ip_network(data.get('prefix', ''), strict=False)
    if prefix.version != 4 or ipaddress.ip_address(ip) not in prefix:
        raise RuntimeError('RIPEstat 返回的网段与公网 IPv4 不匹配')
    asns = [str(asn) for asn in data.get('asns', [])]
    if not asns:
        raise RuntimeError('RIPEstat 未返回起源 ASN，请稍后重试')
    # Only network-info determines origin ASN; parent prefixes must not be merged.
    profile = {'ip': ip, 'asns': asns, 'prefix': str(prefix), 'ripe_raw': raw}
    try:
        overview = request_json('https://stat.ripe.net/data/prefix-overview/data.json?resource=' + ip)
        profile['holders'] = overview.get('data', {}).get('asns', [])
    except (RuntimeError, ValueError, subprocess.TimeoutExpired) as error:
        profile['holder_lookup_error'] = str(error)
    return profile


def normalize_domain(value):
    if not isinstance(value, str):
        return None
    domain = value.strip().lower().rstrip('.')
    if domain.startswith('*.'):
        domain = domain[2:]
    labels = domain.split('.')
    if len(domain) > 253 or len(labels) < 2:
        return None
    if not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label)
               for label in labels):
        return None
    try:
        ipaddress.ip_address(domain)
        return None
    except ValueError:
        pass
    if any(label in {'mail', 'smtp', 'imap', 'pop', 'webmail', 'cpanel',
                     'autoconfig', 'autodiscover', 'localhost', 'ns1', 'ns2'}
           for label in labels):
        return None
    if any(domain == suffix or domain.endswith('.' + suffix)
           for suffix in ('nip.io', 'sslip.io', 'xip.io', 'local', 'arpa')):
        return None
    return domain


def priority(domain):
    suffix = domain.rsplit('.', 1)[-1]
    return ({'com': 0, 'net': 1, 'org': 2}.get(suffix, 3),
            domain.count('.'), len(domain), domain)


def find_domains(profile, maximum):
    ip = ipaddress.ip_address(profile['ip'])
    bgp = ipaddress.ip_network(profile['prefix'])
    nearby = ipaddress.ip_network(str(ip) + '/' + str(max(24, bgp.prefixlen)), strict=False)
    # Bound broad announcements to the local /20 rather than querying an entire ASN.
    wider = bgp if bgp.prefixlen >= 20 else ipaddress.ip_network(str(ip) + '/20', strict=False)
    prefixes = list(dict.fromkeys([str(nearby), str(wider)]))
    domains = {}
    lookups = []
    for prefix in prefixes:
        lookup = {'prefix': prefix}
        try:
            data = request_json('https://bgp.he.net/certs/api/ip-search?ip=' +
                                urllib.parse.quote(prefix, safe=''))
            if not isinstance(data, dict) or not isinstance(data.get('entries'), list):
                raise RuntimeError('证书接口格式改变或返回内容不完整')
            lookup['entries'] = len(data['entries'])
            lookup['raw'] = data
            for entry in data['entries']:
                for hostname in entry.get('hostnames', []):
                    domain = normalize_domain(hostname)
                    if domain:
                        domains.setdefault(domain, set()).add(str(entry.get('ip', '')))
            lookup['status'] = 'ok'
        except (RuntimeError, ValueError, subprocess.TimeoutExpired) as error:
            lookup.update(status='error', error=str(error))
            log('  证书查询失败 ' + prefix + '：' + str(error))
        lookups.append(lookup)
        if len(domains) >= maximum:
            break
    candidates = sorted(domains, key=priority)[:maximum]
    return candidates, {
        'lookups': lookups, 'eligible_domains': len(domains),
        'tested_limit': maximum, 'selected': len(candidates),
        'truncated': len(domains) > maximum,
        'certificate_ips': {domain: sorted(ips) for domain, ips in domains.items()}}


def verify_ip(domain, ip, context, timeout):
    result = {'domain': domain, 'ip': ip, 'passed': False, 'handshakes_ms': []}
    try:
        for index in range(3):
            start = time.monotonic()
            with socket.create_connection((ip, 443), timeout=timeout) as connection:
                with context.wrap_socket(connection, server_hostname=domain) as tls:
                    elapsed = (time.monotonic() - start) * 1000
                    result['tls'] = tls.version()
                    result['alpn'] = tls.selected_alpn_protocol()
                    result['certificate_expires'] = tls.getpeercert()['notAfter']
            result['handshakes_ms'].append(round(elapsed, 2))
            if result['tls'] != 'TLSv1.3' or result['alpn'] != 'h2':
                raise RuntimeError('需要 TLS 1.3 和 ALPN h2')
            if index == 0:
                process = run(['openssl', 's_client', '-connect', ip + ':443',
                               '-servername', domain, '-tls1_3', '-groups', 'X25519',
                               '-alpn', 'h2', '-verify_hostname', domain,
                               '-verify_return_error', '-brief'], timeout + 3, '')
                # stdout may contain binary HTTP/2 frames; retain diagnostic stderr.
                result['openssl_output'] = process.stderr
                result['x25519_ok'] = (process.returncode == 0 and
                                        'Verification: OK' in process.stderr and
                                        'X25519' in process.stderr)
                if not result['x25519_ok']:
                    raise RuntimeError('强制 X25519 / 证书验证失败，见 openssl_output')
                process = run(['curl', '--noproxy', '*', '-4', '-sS', '-I',
                               '--tlsv1.3', '--tls-max', '1.3', '--http2',
                               '--resolve', domain + ':443:' + ip,
                               '--connect-timeout', str(timeout), '--max-time', str(timeout + 5),
                               '-w', '\nRESULT %{http_code} %{http_version} %{remote_ip}\n',
                               'https://' + domain + '/'], timeout + 8)
                result['http_output'] = process.stdout
                result['http_error'] = process.stderr
                if process.returncode or '\nRESULT 200 2 ' + ip not in process.stdout:
                    raise RuntimeError('固定 IP 请求未返回 HTTP/2 200')
        result['median_ms'] = round(statistics.median(result['handshakes_ms']), 2)
        result['passed'] = True
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
        result['failure'] = str(error)
    return result


def verify_domain(domain, profile, context, timeout):
    record = {'domain': domain, 'passed': False, 'attempts': []}
    try:
        addresses = sorted({item[4][0] for item in socket.getaddrinfo(
            domain, 443, socket.AF_INET, socket.SOCK_STREAM)})
    except OSError as error:
        record['failure'] = 'DNS 解析失败：' + str(error)
        return record
    record['resolved_ipv4'] = addresses
    network = ipaddress.ip_network(profile['prefix'])
    for ip in addresses:
        address = ipaddress.ip_address(ip)
        if (not address.is_global or ip == profile['ip'] or address not in network or
                any(address in cf for cf in CF_NETWORKS)):
            continue
        attempt = verify_ip(domain, ip, context, timeout)
        record['attempts'].append(attempt)
        if attempt['passed']:
            record.update({key: value for key, value in attempt.items() if key != 'attempts'})
            record['same_24'] = address in ipaddress.ip_network(profile['ip'] + '/24', strict=False)
            return record
    record['failure'] = ('所有合规 IPv4 的协议检查均失败' if record['attempts'] else
                         '没有同 BGP 网段的可用公网 IPv4（排除本机和已知 CF 网段）')
    return record


def probe_china(domain):
    record = {'domain': domain, 'status': 'unavailable'}
    payload = {'type': 'http', 'target': domain,
               'locations': [{'country': 'CN', 'asn': asn, 'limit': 1}
                             for asn in (4134, 4837, 9808)],
               'measurementOptions': {'protocol': 'HTTPS', 'port': 443,
                                      'request': {'method': 'HEAD', 'path': '/'}}}
    try:
        creation = request_json('https://api.globalping.io/v1/measurements', payload, timeout=12)
        record['creation'] = creation
        measurement_id = creation['id']
        for _ in range(15):
            time.sleep(2)
            data = request_json('https://api.globalping.io/v1/measurements/' + measurement_id, timeout=10)
            record['raw'] = data
            if data.get('status') == 'finished':
                break
        else:
            record['error'] = '公共探针任务尚未完成'
            return record
        probes = []
        for item in data.get('results', []):
            probe, result = item.get('probe', {}), item.get('result', {})
            if probe.get('country') != 'CN':
                continue
            ok = (result.get('status') == 'finished' and result.get('statusCode') == 200
                  and result.get('tls', {}).get('authorized') is True)
            timings = result.get('timings', {})
            timing = (timings['tcp'] + timings['tls'] if ok and
                      all(isinstance(timings.get(key), (int, float)) for key in ('tcp', 'tls'))
                      else None)
            probes.append({'city': probe.get('city'), 'asn': probe.get('asn'), 'ok': ok,
                           'http': result.get('statusCode'), 'ip': result.get('resolvedAddress'),
                           'handshake_ms': timing, 'status': result.get('status')})
        record['probes'] = probes
        record['ok'] = sum(item['ok'] for item in probes)
        record['total'] = len(probes)
        values = [item['handshake_ms'] for item in probes if item['handshake_ms'] is not None]
        record['median_ms'] = statistics.median(values) if values else None
        # Failure here has several causes; it must never be reported as proven blocking.
        record['status'] = ('ok' if len(probes) == 3 and record['ok'] == 3 else
                            'partial' if record['ok'] else 'failed' if probes else 'unavailable')
    except (RuntimeError, ValueError, KeyError, OSError, subprocess.TimeoutExpired) as error:
        record['error'] = str(error)
    return record


def export_results(directory, report):
    results = report['results']
    passed = [item for item in results if item['passed']]
    cn_map = {item['domain']: item for item in report['china_probes']}
    (directory / 'report.json').write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
    (directory / 'domains.txt').write_text(''.join(item['domain'] + '\n' for item in passed), encoding='utf-8')
    fields = ['domain', 'ip', 'same_24', 'median_ms', 'tls', 'alpn', 'x25519_ok',
              'certificate_expires', 'cn_status', 'cn_ok', 'cn_total', 'cn_median_ms']
    with (directory / 'candidates.csv').open('w', encoding='utf-8-sig', newline='') as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for item in passed:
            row = {key: item.get(key, '') for key in fields}
            cn = cn_map.get(item['domain'], {})
            row.update(cn_status=cn.get('status', 'not_tested'), cn_ok=cn.get('ok', ''),
                       cn_total=cn.get('total', ''), cn_median_ms=cn.get('median_ms', ''))
            writer.writerow(row)
    profile = report['network']
    lines = ['# REALITY 邻居域名检索报告', '', '时间（UTC）：' + report['time_utc'],
             '公网 IPv4：' + profile['ip'], '起源 ASN：' + ', '.join('AS' + a for a in profile['asns']),
             'BGP 网段：' + profile['prefix'], '',
             '已测试 %s 个候选，%s 个通过固定 IP 验证。' % (len(results), len(passed)), '',
             '通过条件：三次 TLS 1.3 握手、ALPN h2、可信且名称匹配的证书、强制 X25519、固定 IP 的 HTTP/2 200。',
             '排序：同 /24 优先，其次 VPS 三次 TCP+TLS 握手中位数。国内探针结果单独列出，不改变协议通过判定。', '',
             '|域名|IPv4|同 /24|VPS 握手 ms|国内探针|国内握手 ms|',
             '|---|---|---|---:|---|---:|']
    for item in passed:
        cn = cn_map.get(item['domain'], {})
        cn_text = '%s/%s (%s)' % (cn.get('ok', 0), cn.get('total', 0), cn['status']) if cn else '未测'
        lines.append('|%s|%s|%s|%s|%s|%s|' % (item['domain'], item['ip'],
                     '是' if item['same_24'] else '否', item['median_ms'], cn_text, cn.get('median_ms', '')))
    lines += ['', '## 结果说明', '',
              '- 国内探针测的是候选网站的 HTTPS HEAD 可达性；h2 在 VPS 上验证。',
              '- 探针失败、限流或无节点不等于被阻断，详情见 report.json。',
              '- domains.txt 是候选清单；一个 Target 的 serverNames 中只填该目标能提供匹配证书的名称。',
              '- 本次没有变更节点配置，也没有验证更换目标后的客户端连接和长期稳定性。',
              '- 同网段和响应头不能证明目标完全没有使用 CDN；脚本仅排除内置的已知 Cloudflare 网段。',
              '- 证书库、RIPEstat、Globalping 可能限流或不可用；查不到时查看 JSON 的错误记录。', '']
    lines += ['## 使用前必须自行核查', '',
              '请在自己的设备上关闭代理，用浏览器直连打开候选网站，确认可访问并查看实际页面内容。',
              '建议不要选用涉及黑灰产业务的页面，风险较高。脚本未自动判断网站业务性质，请人工确认后再使用。', '']
    if passed:
        domain = passed[0]['domain']
        lines += ['## 填写示例（未应用）', '', '```text', 'Target / Dest：' + domain + ':443',
                  'serverNames：' + domain, '客户端 SNI：' + domain, '```', '']
    (directory / 'report.md').write_text('\n'.join(lines), encoding='utf-8')


def format_terminal_table(rows):
    def display_width(value):
        return sum(0 if unicodedata.combining(char) else
                   2 if unicodedata.east_asian_width(char) in ('W', 'F') else 1
                   for char in value)

    values = [[str(value) for value in row] for row in rows]
    widths = [max(display_width(row[column]) for row in values)
              for column in range(len(values[0]))]
    return ['  '.join(value + ' ' * (width - display_width(value))
                      for value, width in zip(row, widths)).rstrip()
            for row in values]


def print_final_results(passed, probes, china_requested):
    probe_map = {item['domain']: item for item in probes}
    if china_requested:
        selected = [item for item in passed if probe_map.get(item['domain'], {}).get('status') == 'ok'
                    and probe_map[item['domain']].get('ok') == 3
                    and probe_map[item['domain']].get('total') == 3]
        log('\n========== 国内三网复测全部通过：%s 个 ==========' % len(selected))
        if not selected:
            log('本次没有国内三网复测全部通过的域名；部分通过、接口不可用和未测结果见报告。')
    else:
        selected = passed
        log('\n========== VPS 端检查通过：%s 个（未进行国内复测）==========' % len(selected))
    if selected:
        rows = [['序号', '域名 / 浏览器地址', 'IPv4', 'VPS握手(ms)', '国内握手(ms)', '三网']]
        for index, item in enumerate(selected, 1):
            cn_ms = probe_map.get(item['domain'], {}).get('median_ms')
            cn_status = '3/3' if china_requested else '未测'
            rows.append([index, 'https://' + item['domain'] + '/', item['ip'],
                         item['median_ms'], cn_ms if cn_ms is not None else '未测', cn_status])
        for line in format_terminal_table(rows):
            log(line)
    log('\n【使用前必须自行核查】请在自己的设备上关闭代理，使用浏览器直连打开候选网站，确认可访问并查看实际页面内容。')
    log('建议不要选用涉及黑灰产业务的页面，风险较高；协议和探针通过不等于页面内容已通过人工核查。')
    log('脚本不会自动判断网站业务性质，请自行确认后再选作 REALITY 目标。')


def ensure_environment():
    problems = []
    if sys.version_info < (3, 8) or not ssl.HAS_TLSv1_3:
        problems.append('需要 Python 3.8+，且其 SSL 库支持 TLS 1.3')
    try:
        if not ssl.create_default_context().get_ca_certs():
            problems.append('Python 未加载到可信根证书，需要检查 ca-certificates')
    except (OSError, ssl.SSLError) as error:
        problems.append('Python 根证书检查失败：' + str(error))
    for tool in ('curl', 'openssl'):
        if not shutil.which(tool):
            problems.append('缺少 ' + tool)
    if shutil.which('curl'):
        process = run(['curl', '-V'], 5)
        if process.returncode or 'HTTP2' not in process.stdout:
            problems.append('当前 curl 不支持 HTTP/2')
    if shutil.which('openssl'):
        process = run(['openssl', 's_client', '-help'], 5)
        if '-groups' not in process.stderr + process.stdout:
            problems.append('当前 OpenSSL 不支持 -groups 参数')
    if not problems:
        return
    for problem in problems:
        log('环境检查：' + problem)
    launcher = Path(__file__).resolve().with_suffix('.sh')
    if not launcher.is_file():
        raise RuntimeError('请将配套 reality-neighbor-scan.sh 放在同目录，执行 bash reality-neighbor-scan.sh，由启动脚本询问是否补全环境')
    os.execv('/bin/bash', ['bash', str(launcher)] + sys.argv[1:])


def main():
    parser = argparse.ArgumentParser(description='REALITY 邻居域名检索；终端显示最终清单并保存报告，不修改节点配置。')
    parser.add_argument('--version', action='version', version=VERSION)
    parser.add_argument('--max', type=int, default=300, help='最多检测域名数，1–1000，默认 300')
    parser.add_argument('--workers', type=int, default=4, help='并发数，1–16，默认 4')
    parser.add_argument('--timeout', type=int, default=5, help='单次连接超时秒数，2–15，默认 5')
    parser.add_argument('--cn-top', type=int, default=20, help='国内三网复核前几个候选，0–20，默认 20')
    parser.add_argument('--no-cn', action='store_true', help='跳过国内公共探针')
    parser.add_argument('--out', help='结果目录，必须尚不存在；默认当前目录下按时间命名')
    parser.add_argument('--check-env', action='store_true', help='只检查运行环境；需补全时由启动脚本询问')
    args = parser.parse_args()
    for name, low, high in (('max', 1, 1000), ('workers', 1, 16), ('timeout', 2, 15), ('cn_top', 0, 20)):
        if not low <= getattr(args, name) <= high:
            parser.error('--%s 必须在 %s–%s 之间' % (name.replace('_', '-'), low, high))
    ensure_environment()
    if args.check_env:
        log('运行环境检查通过。')
        return 0
    timestamp = datetime.datetime.now(datetime.timezone.utc)
    directory = Path(args.out or ('reality-results-' + timestamp.strftime('%Y%m%dT%H%M%S') + '-' + str(os.getpid())))
    directory.mkdir(parents=True, exist_ok=False)
    report = {'version': VERSION, 'time_utc': timestamp.isoformat(), 'arguments': vars(args),
              'results': [], 'china_probes': [], 'status': 'running'}
    try:
        log('[1/4] 查询本机公网 IPv4、起源 ASN 和 BGP 网段……')
        profile = network_profile(public_ipv4())
        report['network'] = profile
        log('  %s | %s | %s' % (profile['ip'], ','.join('AS' + a for a in profile['asns']), profile['prefix']))
        log('[2/4] 检索邻居证书域名……')
        candidates, discovery = find_domains(profile, args.max)
        report['discovery'] = discovery
        log('  格式合格 %s 个，本次检测 %s 个' % (discovery['eligible_domains'], len(candidates)))
        log('[3/4] 固定 IPv4 验证协议、证书、X25519 和 HTTP/2 200……')
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.maximum_version = ssl.TLSVersion.TLSv1_3
        context.set_alpn_protocols(['h2', 'http/1.1'])
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
            futures = {pool.submit(verify_domain, domain, profile, context, args.timeout): domain
                       for domain in candidates}
            for index, future in enumerate(concurrent.futures.as_completed(futures), 1):
                result = future.result()
                report['results'].append(result)
                if result['passed']:
                    log('  ✓ %-32s %-16s %s ms' % (result['domain'], result['ip'], result['median_ms']))
                elif index % 25 == 0:
                    log('  进度 %s/%s' % (index, len(candidates)))
        report['results'].sort(key=lambda item: (not item['passed'], not item.get('same_24', False),
                                                item.get('median_ms', float('inf')), item['domain']))
        passed = [item for item in report['results'] if item['passed']]
        log('[4/4] 国内公共探针复核……' if not args.no_cn and args.cn_top else '[4/4] 已跳过国内探针')
        if not args.no_cn and args.cn_top and passed:
            with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
                report['china_probes'] = list(pool.map(probe_china, [item['domain'] for item in passed[:args.cn_top]]))
            for item in report['china_probes']:
                log('  %s：%s %s/%s' % (item['domain'], item['status'], item.get('ok', 0), item.get('total', 0)))
        report['status'] = 'complete' if passed else 'no_candidates'
        export_results(directory, report)
        log('\n完成：%s 个通过。结果目录：%s' % (len(passed), directory.resolve()))
        print_final_results(passed, report['china_probes'], not args.no_cn and args.cn_top > 0)
        if not passed:
            log('本次没有合格结果；接口失败、DNS/协议失败原因见 report.json。')
        return 0 if passed else 2
    except Exception as error:
        report.update(status='error', error=str(error))
        (directory / 'report.json').write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
        raise


if __name__ == '__main__':
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print('\n已取消。', file=sys.stderr)
        sys.exit(130)
    except Exception as error:
        print('错误：' + str(error), file=sys.stderr)
        sys.exit(1)
