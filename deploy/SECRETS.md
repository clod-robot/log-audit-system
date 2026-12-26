# 部署凭据与主机密钥管理（SEC-01）

> 本文档只描述约定与流程，**禁止写入任何真实密码、Token、私钥或主机指纹以外的敏感值**。
> 所有凭据只允许来自环境变量或本地 `deploy/.env`（已被 `.gitignore` 的 `**/.env` 排除，禁止提交）。

## 1. 必须立即轮换的凭据

历史提交/脚本中曾出现明文凭据，视为已泄露，必须在生产与测试环境**全部轮换**：

| 类别 | 涉及位置 | 轮换动作 |
|---|---|---|
| SSH / sudo 口令 | `ssh_run_21.py`、`upload21.py`、`ssh_helper.py` 旧版本 | 修改部署机 `DEPLOY_USER` 与 sudo 口令；更新本地 `deploy/.env` / CI 凭据库；清理旧会话 |
| MySQL root / audit 口令 | `_db21.cmd`、`_be21.cmd`、旧 `cicd_run.sh` | `ALTER USER` 轮换 root 与 `audit` 口令；同步更新目标机 `/opt/log-audit/backend/audit.env` 并重启服务 |
| Redis 口令 | `_locktest.cmd`、旧部署脚本 | 修改 `redis.conf` 的 `requirepass`；同步更新 `REDIS_PASSWORD` 并重启依赖服务 |
| 应用管理员/三权账号口令 | `deploy/tools/verify_*.py`、`probe_viewer.py`、`regress_all.py` 等 | 登录管理端修改 `admin` 及 `SYS_ADMIN`/`SEC_ADMIN`/`AUDIT_ADMIN` 口令；重新生成测试账号口令 |
| Jenkins Token | `jenkins_ctl.py`、`jenkins_job.py` 旧版本 | 在 Jenkins 用户设置中吊销旧 API Token 并重新生成，只写入 `JENKINS_TOKEN` |
| JWT / 归档密钥 | 目标机 `audit.env` | 轮换 `AUDIT_JWT_SECRET`、`AUDIT_ARCHIVE_KEY` 后重启服务，使旧会话与旧密文失效 |
| 测试机 MFA 密钥 | `ADMIN_MFA_SECRET_10021` | 在测试机重置 MFA 绑定并更新本地 `.env` |

轮换后检查历史泄露值已不再出现在仓库中：`python deploy/secret_scan.py` 必须 0 命中。

## 2. 主机密钥校验（known_hosts，fail-closed）

`deploy/ssh_helper.py`、`ssh_run_21.py`、`upload21.py` 统一使用固定 `known_hosts` + `paramiko.RejectPolicy()`：

- 默认读取 `~/.ssh/known_hosts`，可用环境变量 `DEPLOY_KNOWN_HOSTS` 指定其他路径；
- `known_hosts` 文件不存在、主机密钥未知或密钥发生变化时**直接报错退出**，不会自动信任；
- 禁止在部署脚本中使用自动接受未知主机密钥的策略。

### 初始化步骤

1. 通过带外渠道（控制台、运维工单、已有可信记录）取得目标机 SSH 主机公钥指纹；
2. 扫描公钥并计算指纹：

   ```bash
   ssh-keyscan -T 5 -t ed25519,rsa <DEPLOY_HOST> > /tmp/known_hosts.new
   ssh-keygen -lf /tmp/known_hosts.new
   ```

3. 将输出指纹与带外指纹逐字符比对；不一致立即停止并排查中间人；
4. 比对一致后写入固定路径（默认 `~/.ssh/known_hosts`，或 `DEPLOY_KNOWN_HOSTS` 指向的文件）：

   ```bash
   mkdir -p ~/.ssh && chmod 700 ~/.ssh
   touch ~/.ssh/known_hosts && chmod 600 ~/.ssh/known_hosts
   # 仅追加校验通过的目标主机条目，避免污染其他主机记录
   cat /tmp/known_hosts.new >> ~/.ssh/known_hosts
   rm -f /tmp/known_hosts.new
   ```

5. 主机重装或密钥轮换导致指纹变化时：先通过控制台核实新指纹，再 `ssh-keygen -R <DEPLOY_HOST>` 删除旧条目并重新按上述步骤录入。**禁止**通过关闭校验或自动接受新密钥绕过。

## 3. 环境变量清单

### SSH / 部署

| 变量 | 说明 | 是否必填 |
|---|---|---|
| `DEPLOY_HOST` | 目标部署主机（测试机 `.21` 环境示例值写在报错提示中，不写死在脚本） | 是 |
| `DEPLOY_USER` | SSH 登录用户（测试机 `.21` 常用 `mao`） | 是 |
| `DEPLOY_SSH_PASSWORD` | SSH 登录口令 | 是 |
| `DEPLOY_ROOT_PASSWORD` | sudo 口令（`ssh_helper.py sudo` 使用） | 是 |
| `DEPLOY_SUDO_PASSWORD` | 可选，显式指定 sudo 口令时优先于上项 | 否 |
| `DEPLOY_KNOWN_HOSTS` | 固定 known_hosts 路径，默认 `~/.ssh/known_hosts` | 否 |
| `DEPLOY_SSH_PORT` | SSH 端口，默认 22 | 否 |
| `DEPLOY_PATH` | 远端应用根目录，默认 `/opt/log-audit` | 否 |
| `DEPLOY_TMP_DIR` | 远端临时上传目录，默认 `/tmp` | 否 |
| `DEPLOY_FRONTEND_ROOT` | 远端前端根目录，默认 `${DEPLOY_PATH}/frontend` | 否 |
| `DEPLOY_PUBLIC_HOST` / `DEPLOY_PUBLIC_PORT` / `DEPLOY_PUBLIC_URL` | 冒烟与报告展示地址；默认 `http://${DEPLOY_HOST}:8090` | 否 |
| `CICD_ROOT` | 本地流水线源码根目录（Jenkins 工作区） | 否 |
| `DEPLOY_ENV_FILE` | 本地 `.env` 路径，默认 `<repo>/deploy/.env` | 否 |

### 应用 / 数据库 / 测试脚本

| 变量 | 用途 |
|---|---|
| `ADMIN_USER` / `ADMIN_PASSWORD` | 管理端 `admin` 登录（`deploy/tools/*` 回归/验证脚本） |
| `SYS_ADMIN_USER` / `SYS_ADMIN_PASSWORD` | `SYS_ADMIN` 账号 |
| `SEC_ADMIN_USER` / `SEC_ADMIN_PASSWORD` | `SEC_ADMIN` 账号 |
| `AUDIT_ADMIN_USER` / `AUDIT_ADMIN_PASSWORD` | `AUDIT_ADMIN` 账号 |
| `PROBE_VIEWER_USER` / `PROBE_VIEWER_PASSWORD` | `probe_viewer.py` 探测账号 |
| `SCOPE_E2E_VIEWER_USER` / `SCOPE_E2E_VIEWER_PASSWORD` | `verify_scope_e2e.py` 探测账号 |
| `ADMIN_PASSWORD_10021` / `ADMIN_MFA_SECRET_10021` | 测试机 `.21` 管理端登录与 TOTP |
| `JENKINS_URL` / `JENKINS_USER` / `JENKINS_TOKEN` / `JENKINS_JOB` | Jenkins 任务管理脚本 |
| `MYSQL_ROOT_PASSWORD` / `MYSQL_PASSWORD` / `REDIS_PASSWORD` | 运维 `.cmd` 脚本在目标机执行时使用（从环境变量传入，禁止写死） |
| `AUDIT_JWT_SECRET` | 仅 `lock_test*.py` 构造测试验证码摘要时使用 |

### 本地 `deploy/.env` 示例（只写占位符）

```dotenv
DEPLOY_HOST=<CHANGE_ME>
DEPLOY_USER=<CHANGE_ME>
DEPLOY_SSH_PASSWORD=<CHANGE_ME>
DEPLOY_ROOT_PASSWORD=<CHANGE_ME>
DEPLOY_KNOWN_HOSTS=~/.ssh/known_hosts
ADMIN_PASSWORD=<CHANGE_ME>
SYS_ADMIN_PASSWORD=<CHANGE_ME>
SEC_ADMIN_PASSWORD=<CHANGE_ME>
AUDIT_ADMIN_PASSWORD=<CHANGE_ME>
JENKINS_TOKEN=<CHANGE_ME>
MYSQL_ROOT_PASSWORD=<CHANGE_ME>
MYSQL_PASSWORD=<CHANGE_ME>
REDIS_PASSWORD=<CHANGE_ME>
```

要求：`deploy/.env` 仅保留在受控本地/CI 凭据库，权限收紧（Linux `chmod 600`），不进入版本库、不打包、不打印。
`python deploy/secret_scan.py` 与 Jenkinsfile 的「密钥扫描」阶段会在每次流水线阻断硬编码凭据、自动信任主机密钥策略与 shell `eval`。

## 4. 应急流程

1. **发现泄露/扫描命中**：立即停止发布流水线，保留现场日志（不要记录凭据值）；
2. **止血**：轮换对应凭据（SSH、MySQL、Redis、管理员、Jenkins Token、JWT/归档密钥），必要时禁用受影响账号；
3. **排查**：核对目标机登录记录、`journalctl`、MySQL/Redis 连接日志与审计操作日志，确认是否有异常登录或数据访问；
4. **修复**：将脚本改为环境变量/`deploy/.env` 读取，确保 `secret_scan.py` 0 命中并通过 Jenkins 密钥扫描阶段；
5. **验证**：重新下发部署并执行冒烟与回归，确认服务正常且旧凭据全部失效；
6. **复盘**：记录泄露范围、时间线、轮换清单与改进项；若曾进入 git 历史，除轮换外还需评估历史清理方案。
