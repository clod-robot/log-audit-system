# 网络层出站白名单（iptables + ipset）

> 这是日志审计系统 SSRF 防护的**网络层兜底**，与应用层 `SsrfSafeHttpClient`（自定义 DNS 防 rebinding）、
> `OutboundUrlGuard`（地址黑名单）形成纵深防御。应用层负责"拒绝恶意 URL"，本方案负责"即便应用层被绕过，
> 操作系统层面也不允许连到云元数据 / 内网 / 任意公网目标"。

## 一、系统出站目标盘点（为什么白名单是安全的）

| 出站目标 | 用途 | 地址来源 | 是否公网 |
|---|---|---|---|
| MySQL / Kafka / Redis / ES / ClickHouse / MinIO | 核心组件 | `127.0.0.1`（全绑定本机） | 否 |
| 云厂商 OpenAPI | 云账号日志采集 | 管理端配置 | 是 |
| Webhook / 短信网关 | 告警通知 | 管理端配置 | 是 |
| SMTP 邮件网关 | 邮件通知 | 管理端配置 | 是 |
| FTP / NFS | 备份 | 管理端配置 | 否/是 |
| DNS / NTP | 域名解析、时间同步 | 系统配置 | 是 |

**结论**：公网出站只有"云 API / Webhook / 短信 / SMTP"四类，且都由管理端配置驱动——
把它们填进白名单即可，不会误伤本机组件通信。

## 二、三种工作模式（务必按顺序推进）

| 模式 | 行为 | 适用场景 |
|---|---|---|
| `monitor` | 仅记录违规出站（LOG），不阻断 | **上线观察期**：先跑 1~2 周，从日志确认没有遗漏的业务目标 |
| `baseline` | 阻断云元数据/保留段/组播，其余放通 | **默认兜底**：零业务风险，配合应用层已足够 |
| `whitelist` | 默认拒绝一切，仅放通白名单目标 | **最严格**：观察期确认无遗漏后再切，需填全业务目标 |

配置在 `egress-whitelist.conf` 的 `EGRESS_MODE`。也可临时覆盖：
```bash
./apply-egress-whitelist.sh --dry-run --mode whitelist   # 预演严格模式
```

## 三、快速开始

### 1. 编辑配置（单一事实源）

```bash
vi egress-whitelist.conf
```
重点填：
- `ALLOWED_DOMAINS`：云 API / Webhook / 短信 / SMTP 域名（空格分隔）
- `ALLOWED_NETS_V4`：固定公网 IP / CIDR（如堡垒机、固定 webhook IP）
- `DNS_SERVERS` / `NTP_SERVERS`：建议填内网 DNS/NTP 的 CIDR
- `EGRESS_MODE`：先 `monitor`

### 2. 预演（不执行，任意机器可跑）

```bash
./apply-egress-whitelist.sh --dry-run
```

### 3. 下发（需 root，生产机执行）

```bash
# 远程 SSH 场景务必加 --allow-ssh，防止把自己锁在外面
./apply-egress-whitelist.sh --apply --allow-ssh <你的运维源IP>

# 检查是否生效
./apply-egress-whitelist.sh --verify
```

### 4. 观察期结束后收紧

```bash
# 改 egress-whitelist.conf: EGRESS_MODE="whitelist"
./apply-egress-whitelist.sh --apply
```

## 四、域名 IP 刷新

云 API / Webhook 域名 IP 会随 CDN 变化，需定期刷新。二选一：

**方式 A：systemd timer（推荐）**
```bash
cp audit-egress-whitelist.service audit-egress-refresh.service audit-egress-refresh.timer \
  /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now audit-egress-whitelist.service
systemctl enable --now audit-egress-refresh.timer
systemctl list-timers | grep audit-egress
```

**方式 B：cron**
```bash
*/10 * * * * /opt/log-audit/deploy/security/egress/refresh-egress-domains.sh --quiet
```

> 刷新脚本内置防 DNS 劫持：解析出的 IP 若为回环/私网/元数据/组播，会被拒绝加入白名单，
> 避免域名被劫持后反而把内网 IP 放通。

## 五、回滚与排障

```bash
# 一键撤销本方案添加的全部规则与 ipset（不动系统其它规则）
./apply-egress-whitelist.sh --flush

# 查看被拒绝的出站
dmesg | grep AUDIT_EGRESS_DROP
journalctl -k | grep AUDIT_EGRESS_DROP

# 误拦截业务：把目标 IP/CIDR 加入 ALLOWED_NETS_V4 后重跑 --apply，
# 或临时用 refresh 脚本把域名解析进去
```

所有规则挂在自定义链 `AUDIT_EGRESS`，OUTPUT 与 DOCKER-USER 各一条引用，
`--flush` 可整体撤销；`--apply` 前会自动备份当前规则到 `iptables.backup.<时间戳>`。

## 六、不变量（改动脚本时勿破坏）

1. `lo`、`ESTABLISHED,RELATED`、`DNS(53)`、`NTP(123)` 必须放通——否则本机组件通信、DNS 解析、时间同步全断。
2. Docker 网桥网段必须放通——容器间、容器到宿主通信依赖它。
3. `169.254.0.0/16`（云元数据）任何模式都必须拒绝——这是 SSRF 头号目标。
4. 白名单端口默认仅 `80 443 25 465 587 21 20 990`（HTTP/SMTP/FTP），按需调整。
5. `--allow-ssh` 保命规则放最前，远程下发必加。
