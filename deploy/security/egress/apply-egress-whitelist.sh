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
# ============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONF="${EGRESS_CONF:-$SCRIPT_DIR/egress-whitelist.conf}"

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
        --mode)       MODE_OVERRIDE="${2:-}"; shift 2 ;;
        --allow-ssh)  SSH_ALLOW="${2:-}"; shift 2 ;;
        -h|--help)    sed -n '2,18p' "$0"; exit 0 ;;
        *) echo "[FATAL] 未知参数: $1" >&2; exit 2 ;;
    esac
done
[[ -n "$ACTION" ]] || { echo "[FATAL] 请指定 --dry-run/--apply/--verify/--flush" >&2; exit 2; }

# 模式优先级：--mode 参数 > 环境变量 EGRESS_MODE > 配置文件 > baseline
MODE="${MODE_OVERRIDE:-${ENV_MODE:-${EGRESS_MODE:-baseline}}}"
if [[ "$MODE" != "monitor" && "$MODE" != "baseline" && "$MODE" != "whitelist" ]]; then
    echo "[FATAL] EGRESS_MODE 必须是 monitor/baseline/whitelist，当前: $MODE" >&2
    exit 2
fi

IPT="${IPTABLES_BIN:-iptables}"
IPT6="${IP6TABLES_BIN:-ip6tables}"
IPSET="${IPSET_BIN:-ipset}"

# 命令收集器：dry-run 只打印，apply 真实执行
CMDS=()
emit() { CMDS+=("$*"); }
emit_ipset() { CMDS+=("$IPSET $*"); }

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
# 规则渲染：按模式生成命令列表
# ---------------------------------------------------------------------------
render_rules() {
    local tcp_ports udp_ports docker_nets ssh_allow="$SSH_ALLOW"
    tcp_ports="$(join_ports "${ALLOWED_TCP_PORTS:-80 443}")"
    udp_ports="$(join_ports "${ALLOWED_UDP_PORTS:-53 123}")"
    docker_nets="$(detect_docker_subnets)"

    emit "# ===== 模式=$MODE 时间=$(date '+%F %T') ====="

    # 1) 建 ipset（幂等：先 destroy 再 create）
    emit_ipset "create $IPSET_V4 hash:net family inet maxelem ${MAX_ELEM:-65536} -exist"
    emit_ipset "flush $IPSET_V4"
    local net
    for net in ${ALLOWED_NETS_V4:-}; do
        emit_ipset "add $IPSET_V4 $net -exist"
    done
    if [[ -n "${ALLOWED_NETS_V6:-}" ]]; then
        emit_ipset "create $IPSET_V6 hash:net family inet6 maxelem ${MAX_ELEM:-65536} -exist"
        emit_ipset "flush $IPSET_V6"
        for net in ${ALLOWED_NETS_V6:-}; do
            emit_ipset "add $IPSET_V6 $net -exist"
        done
    fi

    # 2) 建自定义链（幂等：先清引用再删链）
    emit "$IPT -w -D OUTPUT -j $CHAIN 2>/dev/null || true"
    emit "$IPT -w -F $CHAIN 2>/dev/null || true"
    emit "$IPT -w -X $CHAIN 2>/dev/null || true"
    emit "$IPT -w -N $CHAIN"

    # 3) 硬拒绝规则（mon=LOG，其余=DROP）
    local VERDICT="DROP"; [[ "$MODE" == "monitor" ]] && VERDICT="LOG --log-prefix \"$LOG_PREFIX \" --log-level 4"
    if [[ "${BLOCK_METADATA:-1}" == "1" ]]; then
        emit "$IPT -w -A $CHAIN -d 169.254.0.0/16 -j $VERDICT"
    fi
    if [[ "${BLOCK_RESERVED:-1}" == "1" ]]; then
        emit "$IPT -w -A $CHAIN -d 0.0.0.0/8 -j $VERDICT"
        emit "$IPT -w -A $CHAIN -d 100.64.0.0/10 -j $VERDICT"
        emit "$IPT -w -A $CHAIN -d 192.0.2.0/24 -j $VERDICT"
        emit "$IPT -w -A $CHAIN -d 198.18.0.0/15 -j $VERDICT"
    fi
    if [[ "${BLOCK_MULTICAST:-1}" == "1" ]]; then
        emit "$IPT -w -A $CHAIN -d 224.0.0.0/4 -j $VERDICT"
    fi

    # 4) 基础放通（任何模式都先放，防止自锁）
    [[ "${ALLOW_LOOPBACK:-1}" == "1" ]] && emit "$IPT -w -A $CHAIN -o lo -j ACCEPT"
    [[ "${ALLOW_ESTABLISHED:-1}" == "1" ]] && emit "$IPT -w -A $CHAIN -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"

    # 运维保命：若指定 --allow-ssh，放通到该主机的 22 端口
    if [[ -n "$ssh_allow" ]]; then
        emit "$IPT -w -A $CHAIN -d $ssh_allow -p tcp --dport 22 -j ACCEPT"
        emit "# [保命规则] 已放通 SSH 出站到 $ssh_allow:22"
    fi

    # DNS / NTP
    if [[ "${ALLOW_DNS:-1}" == "1" ]]; then
        if [[ -n "${DNS_SERVERS:-}" ]]; then
            local d
            for d in ${DNS_SERVERS}; do
                emit "$IPT -w -A $CHAIN -d $d -p udp --dport 53 -j ACCEPT"
                emit "$IPT -w -A $CHAIN -d $d -p tcp --dport 53 -j ACCEPT"
            done
        else
            emit "$IPT -w -A $CHAIN -p udp --dport 53 -j ACCEPT"
            emit "$IPT -w -A $CHAIN -p tcp --dport 53 -j ACCEPT"
        fi
    fi
    if [[ "${ALLOW_NTP:-1}" == "1" ]]; then
        if [[ -n "${NTP_SERVERS:-}" ]]; then
            local n
            for n in ${NTP_SERVERS}; do
                emit "$IPT -w -A $CHAIN -d $n -p udp --dport 123 -j ACCEPT"
            done
        else
            emit "$IPT -w -A $CHAIN -p udp --dport 123 -j ACCEPT"
        fi
    fi

    # Docker 网桥
    local dn
    for dn in ${docker_nets}; do
        emit "$IPT -w -A $CHAIN -d $dn -j ACCEPT"
    done

    # 5) whitelist / baseline 的业务放通
    if [[ "$MODE" == "whitelist" || "$MODE" == "baseline" ]]; then
        # 白名单 IP + 允许端口（白名单域名的 IP 由 refresh 脚本填入 $IPSET_V4）
        if [[ -n "$tcp_ports" ]]; then
            emit "$IPT -w -A $CHAIN -m set --match-set $IPSET_V4 dst -p tcp -m multiport --dports $tcp_ports -j ACCEPT"
        fi
        if [[ -n "$udp_ports" ]]; then
            emit "$IPT -w -A $CHAIN -m set --match-set $IPSET_V4 dst -p udp -m multiport --dports $udp_ports -j ACCEPT"
        fi
        # 4.2 允许域名暂未解析（首次 apply 前会调用 refresh 脚本填充）；这里给出提示
        emit "# 提示: 允许的域名 ${ALLOWED_DOMAINS:-<空>} 需由 refresh-egress-domains.sh 解析入 ipset"
    fi

    # 6) whitelist 末尾默认拒绝 + 限流日志
    if [[ "$MODE" == "whitelist" ]]; then
        emit "$IPT -w -A $CHAIN -m limit --limit ${LOG_LIMIT:-3/minute} -j LOG --log-prefix \"$LOG_PREFIX \" --log-level 4"
        emit "$IPT -w -A $CHAIN -j DROP"
        emit "$IPT -w -A $CHAIN -j RETURN"
    else
        emit "$IPT -w -A $CHAIN -j RETURN"
    fi

    # 7) 挂链到 OUTPUT（放最前，优先于系统其它出站规则）
    emit "$IPT -w -C OUTPUT -j $CHAIN 2>/dev/null || $IPT -w -I OUTPUT 1 -j $CHAIN"

    # 8) DOCKER-USER：容器出站也过同一条链，避免容器成为 SSRF 跳板
    emit "$IPT -w -D DOCKER-USER -j $CHAIN 2>/dev/null || true"
    emit "$IPT -w -C DOCKER-USER -j $CHAIN 2>/dev/null || $IPT -w -I DOCKER-USER 1 -j $CHAIN"
}

# ---------------------------------------------------------------------------
# 执行器
# ---------------------------------------------------------------------------
run_all() {
    local cmd
    for cmd in "${CMDS[@]}"; do
        if [[ "$cmd" == \#* ]]; then
            [[ "$ACTION" == "dry-run" ]] && echo "$cmd"
            continue
        fi
        if [[ "$ACTION" == "dry-run" ]]; then
            echo "$cmd"
        else
            eval "$cmd"
        fi
    done
}

do_apply() {
    for bin in "$IPT" "$IPSET"; do
        command -v "${bin%% *}" >/dev/null 2>&1 || {
            echo "[FATAL] 找不到命令: ${bin%% *}（请安装 iptables / ipset）" >&2; exit 3; }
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
    run_all
    echo "[OK] 出站白名单规则已下发（模式=$MODE）。用 --verify 检查，出问题用 --flush 撤销。"
}

do_verify() {
    echo "[VERIFY] 检查链 $CHAIN 与 ipset ..."
    local rc=0
    "$IPT" -w -n -L "$CHAIN" >/dev/null 2>&1 || { echo "[FAIL] 链 $CHAIN 不存在"; rc=1; }
    "$IPT" -w -n -L OUTPUT 2>/dev/null | grep -q "$CHAIN" || { echo "[FAIL] OUTPUT 未引用 $CHAIN"; rc=1; }
    "$IPSET" list "$IPSET_V4" >/dev/null 2>&1 || { echo "[FAIL] ipset $IPSET_V4 不存在"; rc=1; }
    if [[ $rc -eq 0 ]]; then
        echo "[OK] 规则已生效。白名单条目数: $("$IPSET" list "$IPSET_V4" 2>/dev/null | grep -c '^[0-9]')"
        echo "--- 链规则摘要 ---"
        "$IPT" -w -n -L "$CHAIN" --line-numbers 2>/dev/null | head -40
    fi
    return $rc
}

do_flush() {
    emit "$IPT -w -D OUTPUT -j $CHAIN 2>/dev/null || true"
    emit "$IPT -w -D DOCKER-USER -j $CHAIN 2>/dev/null || true"
    emit "$IPT -w -F $CHAIN 2>/dev/null || true"
    emit "$IPT -w -X $CHAIN 2>/dev/null || true"
    emit_ipset "destroy $IPSET_V4 2>/dev/null || true"
    emit_ipset "destroy $IPSET_V6 2>/dev/null || true"
    if [[ "$ACTION" == "dry-run" ]]; then
        run_all
    else
        [[ "$(id -u)" == "0" ]] || { echo "[FATAL] --flush 需要 root 权限" >&2; exit 4; }
        run_all
        echo "[OK] 出站白名单规则已撤销。"
    fi
}

case "$ACTION" in
    dry-run)  render_rules; echo "# ===== 以下为将要执行的命令（dry-run，未执行）====="; run_all ;;
    apply)    do_apply ;;
    verify)   do_verify ;;
    flush)    do_flush ;;
esac
