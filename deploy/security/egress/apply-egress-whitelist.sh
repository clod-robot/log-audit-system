#!/usr/bin/env bash
# ============================================================================
# 网络层出站白名单下发器（iptables + ipset）
# log-audit-system · 与应用层 SsrfSafeHttpClient / OutboundUrlGuard 形成纵深防御
#
# 用法:
#   ./apply-egress-whitelist.sh --dry-run       # 只渲染规则，不执行（可在任意机器预览）
#   ./apply-egress-whitelist.sh --apply         # 实际下发（需 root）
#   ./apply-egress-whitelist.sh --verify        # 检查规则是否已生效
#   ./apply-egress-whitelist.sh --flush         # 撤销本脚本添加的全部规则与 ipset
#   ./apply-egress-whitelist.sh --apply --allow-ssh 203.0.113.7   # 下发时保命：允许该源 SSH 出站
#
# 设计要点:
#   1) 所有规则挂在自定义链 $CHAIN，一条 -I OUTPUT 引用，整体可毫秒级回滚
#   2) 先放通 lo / ESTABLISHED / DNS / NTP / Docker 网桥，杜绝把自己锁死
#   3) 幂等：重复执行先清旧链再建新链
#   4) 三种模式见 egress-whitelist.conf 注释；默认 baseline 兜底，不误伤业务
#   5) 所有命令均以 Bash 数组参数直接执行，不使用 eval；参数/IP/CIDR/域名严格校验
# ============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONF="${EGRESS_CONF:-$SCRIPT_DIR/egress-whitelist.conf}"

die() {
    echo "[FATAL] $*" >&2
    exit 2
}

if [[ ! -f "$CONF" ]]; then
    echo "[FATAL] 配置文件不存在: $CONF" >&2
    exit 2
fi
# 捕获环境变量覆盖值（环境变量 > 配置文件 > 内置默认）
ENV_MODE="${EGRESS_MODE:-}"
# shellcheck disable=SC1090
source "$CONF"

ACTION=""
SSH_ALLOW=""
MODE_OVERRIDE=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run)    ACTION="dry-run"; shift ;;
        --apply)      ACTION="apply"; shift ;;
        --verify)     ACTION="verify"; shift ;;
        --flush)      ACTION="flush"; shift ;;
        --mode)
            [[ $# -ge 2 && -n "${2:-}" ]] || die "--mode 需要参数值（monitor/baseline/whitelist）"
            MODE_OVERRIDE="$2"; shift 2 ;;
        --allow-ssh)
            [[ $# -ge 2 && -n "${2:-}" ]] || die "--allow-ssh 需要合法 IP/CIDR"
            SSH_ALLOW="$2"; shift 2 ;;
        -h|--help)    sed -n '2,19p' "$0"; exit 0 ;;
        *) die "未知参数: $1" ;;
    esac
done
[[ -n "$ACTION" ]] || die "请指定 --dry-run/--apply/--verify/--flush"

# ---------------------------------------------------------------------------
# 参数校验（全部校验通过后才允许执行任何命令）
# ---------------------------------------------------------------------------
is_uint() { [[ "$1" =~ ^[0-9]+$ ]]; }

is_ipv4() {
    local ip="$1" o1 o2 o3 o4 o
    [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
    IFS=. read -r o1 o2 o3 o4 <<< "$ip"
    for o in "$o1" "$o2" "$o3" "$o4"; do
        (( 10#$o <= 255 )) || return 1
    done
    return 0
}

is_ipv4_cidr() {
    local v="$1" ip mask
    if [[ "$v" == */* ]]; then
        ip="${v%%/*}"; mask="${v#*/}"
        [[ "$mask" =~ ^[0-9]{1,2}$ ]] || return 1
        (( 10#$mask <= 32 )) || return 1
        is_ipv4 "$ip"
    else
        is_ipv4 "$v"
    fi
}

is_ipv6() {
    local ip="$1" parts
    [[ "$ip" =~ ^[0-9A-Fa-f:]+$ ]] || return 1
    [[ "$ip" == *:* ]] || return 1
    [[ "$ip" != *:::* ]] || return 1
    IFS=: read -r -a parts <<< "$ip"
    (( ${#parts[@]} <= 9 )) || return 1
    return 0
}

is_ipv6_cidr() {
    local v="$1" ip mask
    if [[ "$v" == */* ]]; then
        ip="${v%%/*}"; mask="${v#*/}"
        [[ "$mask" =~ ^[0-9]{1,3}$ ]] || return 1
        (( 10#$mask <= 128 )) || return 1
        is_ipv6 "$ip"
    else
        is_ipv6 "$v"
    fi
}

is_ip_or_cidr() { is_ipv4_cidr "$1" || is_ipv6_cidr "$1"; }

is_domain() {
    local d="$1"
    [[ ${#d} -ge 3 && ${#d} -le 253 ]] || return 1
    [[ "$d" =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$ ]]
}

is_port_list() {
    local list="$1" p
    [[ -n "$list" ]] || return 1
    for p in $list; do
        [[ "$p" =~ ^[0-9]{1,5}$ ]] || return 1
        (( 10#$p >= 1 && 10#$p <= 65535 )) || return 1
    done
    return 0
}

validate_list() {
    local kind="$1" list="$2" item
    for item in $list; do
        case "$kind" in
            ipv4)   is_ipv4_cidr "$item" || die "非法 IPv4/CIDR: $item" ;;
            ipv6)   is_ipv6_cidr "$item" || die "非法 IPv6/CIDR: $item" ;;
            ip)     is_ip_or_cidr "$item" || die "非法 IP/CIDR: $item" ;;
            domain) is_domain "$item" || die "非法域名: $item" ;;
        esac
    done
}

# 模式优先级：--mode 参数 > 环境变量 EGRESS_MODE > 配置文件 > baseline
MODE="${MODE_OVERRIDE:-${ENV_MODE:-${EGRESS_MODE:-baseline}}}"
case "$MODE" in
    monitor|baseline|whitelist) ;;
    *) die "EGRESS_MODE 必须是 monitor/baseline/whitelist，当前: $MODE" ;;
esac

if [[ -n "$SSH_ALLOW" ]]; then
    is_ip_or_cidr "$SSH_ALLOW" || die "--allow-ssh 仅允许合法 IP/CIDR: $SSH_ALLOW"
fi

IPT="${IPTABLES_BIN:-iptables}"
IPT6="${IP6TABLES_BIN:-ip6tables}"
IPSET="${IPSET_BIN:-ipset}"

validate_config() {
    [[ "$IPT" =~ ^[A-Za-z0-9_./-]+$ ]] || die "IPTABLES_BIN 非法: $IPT"
    [[ "$IPSET" =~ ^[A-Za-z0-9_./-]+$ ]] || die "IPSET_BIN 非法: $IPSET"
    [[ "${CHAIN:-}" =~ ^[A-Za-z0-9_.-]{1,28}$ ]] || die "CHAIN 非法: ${CHAIN:-<空>}"
    [[ "${IPSET_V4:-}" =~ ^[A-Za-z0-9_.-]{1,31}$ ]] || die "IPSET_V4 非法: ${IPSET_V4:-<空>}"
    [[ "${IPSET_V6:-}" =~ ^[A-Za-z0-9_.-]{1,31}$ ]] || die "IPSET_V6 非法: ${IPSET_V6:-<空>}"
    [[ "${LOG_PREFIX:-}" =~ ^[A-Za-z0-9_.-]{1,29}$ ]] || die "LOG_PREFIX 非法: ${LOG_PREFIX:-<空>}"
    [[ "${LOG_LIMIT:-3/minute}" =~ ^[0-9]+/(second|minute|hour|day)$ ]] || die "LOG_LIMIT 非法: ${LOG_LIMIT:-<空>}"
    is_uint "${MAX_ELEM:-65536}" || die "MAX_ELEM 非法: ${MAX_ELEM:-<空>}"
    validate_list ipv4 "${ALLOWED_NETS_V4:-}"
    validate_list ipv6 "${ALLOWED_NETS_V6:-}"
    validate_list ip "${DNS_SERVERS:-}"
    validate_list ip "${NTP_SERVERS:-}"
    validate_list ipv4 "${DOCKER_SUBNETS:-}"
    validate_list domain "${ALLOWED_DOMAINS:-}"
    if [[ -n "${ALLOWED_TCP_PORTS:-80 443}" ]]; then
        is_port_list "${ALLOWED_TCP_PORTS:-80 443}" || die "ALLOWED_TCP_PORTS 非法"
    fi
    if [[ -n "${ALLOWED_UDP_PORTS:-53 123}" ]]; then
        is_port_list "${ALLOWED_UDP_PORTS:-53 123}" || die "ALLOWED_UDP_PORTS 非法"
    fi
}

validate_config

# ---------------------------------------------------------------------------
# 命令执行器：全部使用 Bash 数组参数调用，无 eval
# ---------------------------------------------------------------------------
run_cmd() {
    local -a argv=("$@")
    if [[ "$ACTION" == "dry-run" ]]; then
        printf '%s\n' "${argv[*]}"
    else
        "${argv[@]}"
    fi
}

run_try() {
    local -a argv=("$@")
    if [[ "$ACTION" == "dry-run" ]]; then
        printf '%s || true\n' "${argv[*]}"
    else
        "${argv[@]}" 2>/dev/null || true
    fi
}

note() {
    if [[ "$ACTION" == "dry-run" ]]; then
        printf '%s\n' "$*"
    fi
}

ensure_jump() {
    local chain="$1" target="$2" pos="$3"
    if [[ "$ACTION" == "dry-run" ]]; then
        printf '%s -w -C %s -j %s 2>/dev/null || %s -w -I %s %s -j %s\n' \
            "$IPT" "$chain" "$target" "$IPT" "$chain" "$pos" "$target"
        return 0
    fi
    if ! "$IPT" -w -C "$chain" -j "$target" 2>/dev/null; then
        "$IPT" -w -I "$chain" "$pos" -j "$target"
    fi
}

# 端口列表 -> iptables multiport 参数（如 "80,443,25"）
join_ports() {
    local out="" p
    for p in $1; do
        [[ -z "$out" ]] && out="$p" || out="$out,$p"
    done
    printf '%s' "$out"
}

# 自动探测 docker 网桥网段（仅 dry-run 时尽力而为，探测不到就用配置/留空）
detect_docker_subnets() {
    if [[ -n "${DOCKER_SUBNETS:-}" ]]; then
        printf '%s' "$DOCKER_SUBNETS"
        return
    fi
    local nets=""
    if command -v ip >/dev/null 2>&1; then
        nets="$(ip -4 -o addr show 2>/dev/null | awk '$2 ~ /^(docker0|br-)/ {print $4}' | grep -v '^$' | tr '\n' ' ' || true)"
    fi
    printf '%s' "$nets"
}

# ---------------------------------------------------------------------------
# 规则渲染与执行：按模式生成并下发
# ---------------------------------------------------------------------------
render_rules() {
    local tcp_ports udp_ports docker_nets net d n dn
    tcp_ports="$(join_ports "${ALLOWED_TCP_PORTS:-80 443}")"
    udp_ports="$(join_ports "${ALLOWED_UDP_PORTS:-53 123}")"
    docker_nets="$(detect_docker_subnets)"
    for dn in $docker_nets; do
        is_ipv4_cidr "$dn" || die "探测到非法 Docker 网段: $dn"
    done

    note "# ===== 模式=$MODE 时间=$(date '+%F %T') ====="

    # 1) 建 ipset（幂等：create -exist + flush）
    run_cmd "$IPSET" create "$IPSET_V4" hash:net family inet maxelem "${MAX_ELEM:-65536}" -exist
    run_cmd "$IPSET" flush "$IPSET_V4"
    for net in ${ALLOWED_NETS_V4:-}; do
        run_cmd "$IPSET" add "$IPSET_V4" "$net" -exist
    done
    if [[ -n "${ALLOWED_NETS_V6:-}" ]]; then
        run_cmd "$IPSET" create "$IPSET_V6" hash:net family inet6 maxelem "${MAX_ELEM:-65536}" -exist
        run_cmd "$IPSET" flush "$IPSET_V6"
        for net in ${ALLOWED_NETS_V6:-}; do
            run_cmd "$IPSET" add "$IPSET_V6" "$net" -exist
        done
    fi

    # 2) 建自定义链（幂等：先清引用再删链）
    run_try "$IPT" -w -D OUTPUT -j "$CHAIN"
    run_try "$IPT" -w -F "$CHAIN"
    run_try "$IPT" -w -X "$CHAIN"
    run_cmd "$IPT" -w -N "$CHAIN"

    # 3) 硬拒绝规则（monitor=LOG，其余=DROP）
    local -a verdict
    if [[ "$MODE" == "monitor" ]]; then
        verdict=(-j LOG --log-prefix "$LOG_PREFIX " --log-level 4)
    else
        verdict=(-j DROP)
    fi
    if [[ "${BLOCK_METADATA:-1}" == "1" ]]; then
        run_cmd "$IPT" -w -A "$CHAIN" -d 169.254.0.0/16 "${verdict[@]}"
    fi
    if [[ "${BLOCK_RESERVED:-1}" == "1" ]]; then
        run_cmd "$IPT" -w -A "$CHAIN" -d 0.0.0.0/8 "${verdict[@]}"
        run_cmd "$IPT" -w -A "$CHAIN" -d 100.64.0.0/10 "${verdict[@]}"
        run_cmd "$IPT" -w -A "$CHAIN" -d 192.0.2.0/24 "${verdict[@]}"
        run_cmd "$IPT" -w -A "$CHAIN" -d 198.18.0.0/15 "${verdict[@]}"
    fi
    if [[ "${BLOCK_MULTICAST:-1}" == "1" ]]; then
        run_cmd "$IPT" -w -A "$CHAIN" -d 224.0.0.0/4 "${verdict[@]}"
    fi

    # 4) 基础放通（任何模式都先放，防止自锁）
    if [[ "${ALLOW_LOOPBACK:-1}" == "1" ]]; then
        run_cmd "$IPT" -w -A "$CHAIN" -o lo -j ACCEPT
    fi
    if [[ "${ALLOW_ESTABLISHED:-1}" == "1" ]]; then
        run_cmd "$IPT" -w -A "$CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    fi

    # 运维保命：若指定 --allow-ssh，放通到该主机的 22 端口
    if [[ -n "$SSH_ALLOW" ]]; then
        run_cmd "$IPT" -w -A "$CHAIN" -d "$SSH_ALLOW" -p tcp --dport 22 -j ACCEPT
        note "# [保命规则] 已放通 SSH 出站到 $SSH_ALLOW:22"
    fi

    # DNS / NTP
    if [[ "${ALLOW_DNS:-1}" == "1" ]]; then
        if [[ -n "${DNS_SERVERS:-}" ]]; then
            for d in ${DNS_SERVERS}; do
                run_cmd "$IPT" -w -A "$CHAIN" -d "$d" -p udp --dport 53 -j ACCEPT
                run_cmd "$IPT" -w -A "$CHAIN" -d "$d" -p tcp --dport 53 -j ACCEPT
            done
        else
            run_cmd "$IPT" -w -A "$CHAIN" -p udp --dport 53 -j ACCEPT
            run_cmd "$IPT" -w -A "$CHAIN" -p tcp --dport 53 -j ACCEPT
        fi
    fi
    if [[ "${ALLOW_NTP:-1}" == "1" ]]; then
        if [[ -n "${NTP_SERVERS:-}" ]]; then
            for n in ${NTP_SERVERS}; do
                run_cmd "$IPT" -w -A "$CHAIN" -d "$n" -p udp --dport 123 -j ACCEPT
            done
        else
            run_cmd "$IPT" -w -A "$CHAIN" -p udp --dport 123 -j ACCEPT
        fi
    fi

    # Docker 网桥
    for dn in $docker_nets; do
        run_cmd "$IPT" -w -A "$CHAIN" -d "$dn" -j ACCEPT
    done

    # 5) whitelist / baseline 的业务放通
    if [[ "$MODE" == "whitelist" || "$MODE" == "baseline" ]]; then
        if [[ -n "$tcp_ports" ]]; then
            run_cmd "$IPT" -w -A "$CHAIN" -m set --match-set "$IPSET_V4" dst -p tcp -m multiport --dports "$tcp_ports" -j ACCEPT
        fi
        if [[ -n "$udp_ports" ]]; then
            run_cmd "$IPT" -w -A "$CHAIN" -m set --match-set "$IPSET_V4" dst -p udp -m multiport --dports "$udp_ports" -j ACCEPT
        fi
        note "# 提示: 允许的域名 ${ALLOWED_DOMAINS:-<空>} 需由 refresh-egress-domains.sh 解析入 ipset"
    fi

    # 6) whitelist 末尾默认拒绝 + 限流日志
    if [[ "$MODE" == "whitelist" ]]; then
        run_cmd "$IPT" -w -A "$CHAIN" -m limit --limit "${LOG_LIMIT:-3/minute}" -j LOG --log-prefix "$LOG_PREFIX " --log-level 4
        run_cmd "$IPT" -w -A "$CHAIN" -j DROP
        run_cmd "$IPT" -w -A "$CHAIN" -j RETURN
    else
        run_cmd "$IPT" -w -A "$CHAIN" -j RETURN
    fi

    # 7) 挂链到 OUTPUT（放最前，优先于系统其它出站规则）
    ensure_jump OUTPUT "$CHAIN" 1

    # 8) DOCKER-USER：容器出站也过同一条链，避免容器成为 SSRF 跳板
    if [[ "$ACTION" == "dry-run" ]]; then
        run_try "$IPT" -w -D DOCKER-USER -j "$CHAIN"
        ensure_jump DOCKER-USER "$CHAIN" 1
    elif "$IPT" -w -n -L DOCKER-USER >/dev/null 2>&1; then
        run_try "$IPT" -w -D DOCKER-USER -j "$CHAIN"
        ensure_jump DOCKER-USER "$CHAIN" 1
    else
        echo "[WARN] 未检测到 DOCKER-USER 链，跳过容器出站规则" >&2
    fi
}

do_apply() {
    for bin in "$IPT" "$IPSET"; do
        command -v "$bin" >/dev/null 2>&1 || {
            echo "[FATAL] 找不到命令: $bin（请安装 iptables / ipset）" >&2; exit 3; }
    done
    [[ "$(id -u)" == "0" ]] || { echo "[FATAL] --apply 需要 root 权限" >&2; exit 4; }

    # 下发前备份当前规则，便于人工回滚
    local backup="$SCRIPT_DIR/iptables.backup.$(date '+%Y%m%d-%H%M%S')"
    local savecmd="${IPT%-tables}-save"   # iptables -> iptables-save
    if command -v "$savecmd" >/dev/null 2>&1; then
        "$savecmd" > "$backup" 2>/dev/null || true
        echo "[INFO] 已备份当前 iptables 规则到: $backup"
    else
        echo "[WARN] 未找到 $savecmd，跳过备份（回滚请用 --flush）"
    fi

    # 先把允许的域名解析进 ipset（调用刷新脚本，失败不致命，保留已有条目）
    if [[ -n "${ALLOWED_DOMAINS:-}" ]]; then
        bash "$SCRIPT_DIR/refresh-egress-domains.sh" --quiet || echo "[WARN] 域名刷新失败，将仅使用静态 IP/CIDR"
    fi

    render_rules
    echo "[OK] 出站白名单规则已下发（模式=$MODE）。用 --verify 检查，出问题用 --flush 撤销。"
}

do_verify() {
    echo "[VERIFY] 检查链 $CHAIN 与 ipset ..."
    local rc=0
    "$IPT" -w -n -L "$CHAIN" >/dev/null 2>&1 || { echo "[FAIL] 链 $CHAIN 不存在"; rc=1; }
    "$IPT" -w -n -L OUTPUT 2>/dev/null | grep -q -- "$CHAIN" || { echo "[FAIL] OUTPUT 未引用 $CHAIN"; rc=1; }
    "$IPSET" list "$IPSET_V4" >/dev/null 2>&1 || { echo "[FAIL] ipset $IPSET_V4 不存在"; rc=1; }
    if [[ $rc -eq 0 ]]; then
        echo "[OK] 规则已生效。白名单条目数: $("$IPSET" list "$IPSET_V4" 2>/dev/null | grep -c '^[0-9]')"
        echo "--- 链规则摘要 ---"
        "$IPT" -w -n -L "$CHAIN" --line-numbers 2>/dev/null | head -40
    fi
    return $rc
}

do_flush() {
    [[ "$(id -u)" == "0" ]] || { echo "[FATAL] --flush 需要 root 权限" >&2; exit 4; }
    run_try "$IPT" -w -D OUTPUT -j "$CHAIN"
    run_try "$IPT" -w -D DOCKER-USER -j "$CHAIN"
    run_try "$IPT" -w -F "$CHAIN"
    run_try "$IPT" -w -X "$CHAIN"
    run_try "$IPSET" destroy "$IPSET_V4"
    run_try "$IPSET" destroy "$IPSET_V6"
    echo "[OK] 出站白名单规则已撤销。"
}

case "$ACTION" in
    dry-run)  note "# ===== 以下为将要执行的命令（dry-run，未执行）====="; render_rules ;;
    apply)    do_apply ;;
    verify)   do_verify ;;
    flush)    do_flush ;;
esac
