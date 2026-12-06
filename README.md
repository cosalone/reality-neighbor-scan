# REALITY 邻居域名检索

自动查询 VPS 的公网 IPv4、起源 ASN 和 BGP 网段，从证书库检索邻居域名。固定目标 IP 验证 TLS 1.3、HTTP/2、可信证书、X25519 和 HTTP 200，并测量三次握手延迟。

默认检测最多 300 个候选，对前 20 个合格域名进行国内电信、联通、移动复测。在 SSH 终端列出三网全部通过的清单，同时保存 Markdown、CSV、JSON 和域名清单。使用前请自行关闭代理，用浏览器直连核查页面内容，建议避开黑灰产页面。

## 一键启动

在 Linux VPS 的 Bash 终端执行，需要先有 curl：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/cosalone/reality-neighbor-scan/main/install.sh)
```

自动下载固定版本到临时目录，运行结束后清理下载文件；报告保存在运行命令时所在目录。需要 Python 3.8+、可信根证书、支持 HTTP/2 的 curl 和支持 TLS 1.3/X25519 的 OpenSSL。环境不符时询问是否安装或升级指定依赖，输入 `y` 才执行，需要 root 或 sudo 权限。支持 apt-get、dnf、yum、apk，不修改节点配置。

指定参数示例：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/cosalone/reality-neighbor-scan/main/install.sh) --max 600 --cn-top 20
```

## 参数

|参数|默认|说明|
|---|---:|---|
|`--max`|300|最多检测候选数，1–1000|
|`--workers`|4|VPS 检测并发数，1–16|
|`--timeout`|5|单次连接超时秒数，2–15|
|`--cn-top`|20|国内复测前几个合格候选，0–20，不保证全部通过|
|`--no-cn`|关闭|跳过国内复测|
|`--out`|自动命名|报告目录，必须尚不存在|
|`--check-env`|关闭|只检查环境，环境不符时询问是否补全|
|`--help` / `--version`|—|帮助 / 版本|

查询从本机 `/24` 开始，候选不足时扩展至所在 BGP 网段，最大查询范围限制在本机所在 `/20`；不遍历整个 ASN。候选先按域名格式排序并截取检测上限，通过后按同 `/24` 优先、VPS 握手延迟排序。国内探针失败不直接判定为被阻断；本工具不自动识别网站业务性质。

## 参考项目

- [G1oow/RC](https://github.com/G1oow/RC)：运维入口及 REALITY 目标筛选流程参考。
- [huawuhen/vless-vision-reality-ash](https://github.com/huawuhen/vless-vision-reality-ash)：ASN、邻居证书检索和国内探针流程参考。
