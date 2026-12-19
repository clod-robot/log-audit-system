# 生产环境安全检查清单（log-audit-system）

> 应用在生产 profile（`SPRING_PROFILES_ACTIVE=prod`）启动时会执行 `ProductionSecurityGuard` 的
> fail-closed 校验：**下列"必需"项任一缺失，应用将拒绝启动**。这是为了防止 SSRF 白名单失效、
> Agent 注册接口无鉴权、跨域策略放开等严重风险。

## 一、必需环境变量（缺失则启动失败）

| 环境变量 | 配置键 | 说明 | 生成示例 |
|---|---|---|---|
| `AUDIT_JWT_SECRET` | `audit.jwt.secret` | JWT 签名密钥，≥32 字节 | `openssl rand -hex 32` |
| `SYSLOG_ALLOWED_SOURCES` | `netty.syslog.allowed-sources` | Syslog 可信源网段（CIDR，逗号分隔） | `10.0.0.0/8,192.168.0.0/16` |
| `AUDIT_AGENT_ENROLL_TOKEN` | `audit.agent.enroll-token` | Agent 注册接入口令 | `openssl rand -hex 24` |
| `CORS_ORIGINS` | `audit.cors.allowed-origins` | 前端 Origin 白名单（真实域名，勿用 `*`） | `https://audit.example.com` |

> 注：`AUDIT_JWT_SECRET` 由 `JwtUtil` 在启动期校验，其余三项由 `ProductionSecurityGuard` 校验。

## 二、强烈建议配置（安全默认值，生产应收紧）

| 环境变量 | 默认值 | 建议 |
|---|---|---|
| `AUDIT_STORAGE_VOLUME_ROOTS` | `/data,/mnt,/media,/srv,/opt/log-audit,/var/lib/log-audit` | 收紧为实际挂载点，如 `/data/audit` |
| `TRUSTED_PROXIES` | `127.0.0.1,::1`（prod 下为空） | 显式声明反向代理 IP，防止伪造 X-Forwarded-For |
| `MYSQL_SSL` | `true` | 保持开启，生产必须 TLS 连接数据库 |
| `SYSLOG_TLS_ENABLED` | `true` | 保持开启（RFC 5425） |
| `SYSLOG_TLS_PASSWORD` | 空（首次随机生成 `.pwd`） | 用密钥管理注入，勿落盘明文 |

## 三、网络层纵深防御（代码层防护的兜底）— 已提供方案

出站 HTTP 已改用 `SsrfSafeHttpClient`（自定义 DNS 解析器防 DNS rebinding）。网络层兜底方案已落地在
`deploy/security/egress/`，详见该目录 `README.md`。核心要点：

- **直接阻断**：云元数据 `169.254.169.254/16`、保留段、组播（任何模式生效）
- **出站白名单**：仅放通云 API / Webhook / 短信 / SMTP 目标（域名通过 `refresh-egress-domains.sh` 定期解析入 ipset）
- **三种模式**：`monitor`（观察，仅记录）→ `baseline`（默认兜底，阻断危险目标）→ `whitelist`（默认拒绝，严格）
- **不误伤**：本机组件（127.0.0.1）、DNS、NTP、Docker 网桥全部放通

部署三步：
```bash
cd /opt/log-audit/deploy/security/egress
vi egress-whitelist.conf                                   # 填 ALLOWED_DOMAINS 等，先设 EGRESS_MODE=monitor
./apply-egress-whitelist.sh --dry-run                      # 预演
./apply-egress-whitelist.sh --apply --allow-ssh <运维源IP>  # 下发（远程必加保命规则）
./apply-egress-whitelist.sh --verify                       # 校验
# 观察期无遗漏后，把 EGRESS_MODE 改为 whitelist 重新 --apply 收紧
```

配套 systemd 单元：`audit-egress-whitelist.service`（开机加载）、`audit-egress-refresh.timer`（每 10 分钟刷新域名 IP）。

## 四、启动自检命令

```bash
export SPRING_PROFILES_ACTIVE=prod
export AUDIT_JWT_SECRET="$(openssl rand -hex 32)"
export SYSLOG_ALLOWED_SOURCES="10.0.0.0/8"
export AUDIT_AGENT_ENROLL_TOKEN="$(openssl rand -hex 24)"
export CORS_ORIGINS="https://audit.example.com"
java -jar log-audit-system-1.0.0.jar
# 若任一必需项缺失，日志会出现 "生产环境缺少必需的安全配置" 并立即退出。
```
