#!/usr/bin/env bash
# ============================================================================
# 出站白名单 · 域名刷新器
# 把 egress-whitelist.conf 中 ALLOWED_DOMAINS 的 A/AAAA 记录解析后进 ipset。
#
# 云 OpenAPI / Webhook / 短信网关的 IP 会随 CDN / DNS 调度变化，
# 需定期刷新（建议 cron 每 10 分钟）：
#   */10 * * * * /opt/log-audit/deploy/security/egress/refresh-egress-domains.sh --quiet
#
# 用法:
#   ./refresh-egress-domains.sh             # 刷新并打印结果
#   ./refresh-egress-domains.sh --dry-run   # 只显示将解析的域名，不查询不改 ipset
#   ./refresh-egress-domains.sh --quiet     # 静默，仅供 cron 使用
#
# 安全说明：解析出的 IP 会逐一经过私网/回环/元数据过滤（复用同样的语义），
# 防止域名被劫持指向内网时反而把内网 IP 加进白名单。
# ============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONF="${EGRESS_CONF:-$SCRIPT_DIR/egress-whitelist.conf}"
[[ -f "$CONF" ]] || { echo "[FATAL] 配置不存在: $CONF" >&2; exit 2; }
# shellcheck disable=SC1090
source "$CONF"

IPSET="${IPSET_BIN:-ipset}"
QUIET=0
DRY=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --quiet)   QUIET=1; shift ;;
        --dry-run) DRY=1; shift ;;
        -h|--help) sed -n '2,16p' "$0"; exit 0 ;;
        *) echo "[FATAL] 未知参数: $1" >&2; exit 2 ;;
    esac
done

log() { [[ $QUIET -eq 1 ]] || echo "$@"; }

die() {
    echo "[FATAL] $*" >&2
    exit 2
}

# 合法主机名/域名（仅字母数字、连字符、点；至少两个标签）
is_domain() {
    local d="$1"
    [[ ${#d} -ge 3 && ${#d} -le 253 ]] || return 1
    [[ "$d" =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$ ]]
}

# 合法 IPv4 地址（resolve_host 返回的 A 记录）
is_ipv4() {
    local ip="$1" o1 o2 o3 o4 o
    [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
    IFS=. read -r o1 o2 o3 o4 <<< "$ip"
    for o in "$o1" "$o2" "$o3" "$o4"; do
        (( 10#$o <= 255 )) || return 1
    done
    return 0
}

# 判断 IP 是否为"禁止加入白名单"的地址（与 OutboundUrlGuard.isForbidden 同语义）
is_forbidden_ip() {
    local ip="$1"
    case "$ip" in
        127.*|169.254.*|0.*|10.*|192.168.*) return 0 ;;
        172.*)  local b="${ip#172.}"; b="${b%%.*}"; [[ "$b" -ge 16 && "$b" -le 31 ]] && return 0 ;;
        192.0.2.*|198.18.*|198.51.100.*|203.0.113.*|224.*|239.*|240.*) return 0 ;;
        ::1|fc*|fd*|fe80*|::) return 0 ;;
    esac
    # 精确匹配常见保留段
    case "$ip" in
        100.64.*|100.65.*|100.66.*|100.67.*|100.68.*|100.69.*|100.70.*|100.71.*|100.72.*|100.73.*|100.74.*|100.75.*|100.76.*|100.77.*|100.78.*|100.79.*|100.80.*|100.81.*|100.82.*|100.83.*|100.84.*|100.85.*|100.86.*|100.87.*|100.88.*|100.89.*|100.90.*|100.91.*|100.92.*|100.93.*|100.94.*|100.95.*|100.96.*|100.97.*|100.98.*|100.99.*|100.100.*|100.101.*|100.102.*|100.103.*|100.104.*|100.105.*|100.106.*|100.107.*|100.108.*|100.109.*|100.110.*|100.111.*|100.112.*|100.113.*|100.114.*|100.115.*|100.116.*|100.117.*|100.118.*|100.119.*|100.120.*|100.121.*|100.122.*|100.123.*|100.124.*|100.125.*|100.126.*|100.127.*) return 0 ;;
    esac
    return 1
}

# 解析域名 -> IP 列表（优先 getent，退化到 nslookup）
resolve_host() {
    local host="$1"
    if command -v getent >/dev/null 2>&1; then
        getent ahostsv4 "$host" 2>/dev/null | awk '{print $1}' | sort -u
    elif command -v nslookup >/dev/null 2>&1; then
        nslookup "$host" 2>/dev/null | awk '/^Address:/{print $2}' | grep -v '^127\.' | sort -u
    fi
}

DOMAINS="${ALLOWED_DOMAINS:-}"
if [[ -z "$DOMAINS" ]]; then
    log "[INFO] ALLOWED_DOMAINS 为空，无需刷新。当前仅使用静态 IP/CIDR。"
    exit 0
fi

# 执行任何命令前先校验配置，非法值直接退出
[[ "${IPSET_V4:-}" =~ ^[A-Za-z0-9_.-]{1,31}$ ]] || die "IPSET_V4 非法: ${IPSET_V4:-<空>}"
[[ "${MAX_ELEM:-65536}" =~ ^[0-9]+$ ]] || die "MAX_ELEM 非法: ${MAX_ELEM:-<空>}"
[[ "${IPSET:-ipset}" =~ ^[A-Za-z0-9_./-]+$ ]] || die "IPSET_BIN 非法: ${IPSET:-<空>}"
for d in $DOMAINS; do
    is_domain "$d" || die "ALLOWED_DOMAINS 含非法域名: $d"
done

if [[ $DRY -eq 1 ]]; then
    echo "[DRY-RUN] 将解析并加入 ipset $IPSET_V4 的域名:"
    for d in $DOMAINS; do echo "  - $d"; done
    exit 0
fi

command -v "$IPSET" >/dev/null 2>&1 || { echo "[FATAL] 找不到 ipset" >&2; exit 3; }
[[ "$(id -u)" == "0" ]] || { echo "[FATAL] 刷新 ipset 需要 root 权限" >&2; exit 4; }
"$IPSET" create "$IPSET_V4" hash:net family inet maxelem "${MAX_ELEM:-65536}" -exist

added=0
skipped=0
for d in $DOMAINS; do
    ips="$(resolve_host "$d" || true)"
    if [[ -z "$ips" ]]; then
        log "[WARN] 域名解析失败: $d"
        skipped=$((skipped+1))
        continue
    fi
    while IFS= read -r ip; do
        [[ -z "$ip" ]] && continue
        if ! is_ipv4 "$ip"; then
            log "[WARN] 域名 $d 解析到非法 IPv4 地址 $ip，已忽略"
            skipped=$((skipped+1))
            continue
        fi
        if is_forbidden_ip "$ip"; then
            log "[WARN] 域名 $d 解析到受限地址 $ip，已忽略（防 DNS 劫持投毒白名单）"
            skipped=$((skipped+1))
            continue
        fi
        "$IPSET" add "$IPSET_V4" "$ip/32" -exist
        log "[ADD] $d -> $ip/32"
        added=$((added+1))
    done <<< "$ips"
done

log "[OK] 域名刷新完成: 新增/更新 $added 条，跳过 $skipped 条。"
