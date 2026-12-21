# 威胁情报与 ATT&CK 落地说明（P0）

> 目标：把日志审计系统从「合规导向的集中式审计平台」向「接近一流 SIEM」推进的第一步——
> 补齐威胁情报（IOC）检测与 MITRE ATT&CK 覆盖度，同时不破坏既有安全闭环与双版本检索架构。

---

## 一、能力总览

| 能力 | 实现 | 状态 |
|---|---|---|
| IOC 指标库 | `threat_ioc` 表，ip/domain/url/md5/sha256，归一化 + 唯一键幂等 | ✅ |
| 匹配引擎 | 内存不可变快照 + O(1) 精确匹配 + 域名后缀匹配，热路径不查库 | ✅ |
| 命中提权 | 按置信度/风险分阈值 + Redis 去重窗口，生成告警并留痕 | ✅ |
| 命中取证 | `ioc_hit` 表，含被去重抑制的命中，回答「为什么这条没告警」 | ✅ |
| 情报源拉取 | abuse.ch URLhaus/Feodo/SSLBL、CISA KEV、OTX，全走 `SsrfSafeHttpClient` | ✅ |
| 批量导入 | 纯文本黑名单 / CSV / JSON（OTX / STIX 2.1 / 通用数组） | ✅ |
| ATT&CK 覆盖度 | 14 战术，规则 + IOC 双维度聚合，内置规则按分类自动映射 | ✅ |
| 管理页面 | 系统管理 → 威胁情报，IOC/情报源/命中/覆盖度四个页签 | ✅ |

---

## 二、默认关闭与启用步骤（重要）

威胁情报匹配与情报拉取**默认全部关闭**，这是 fail-closed 原则的延续，原因：

1. 生产环境有出站白名单，情报源域名未放通时拉取必然失败；
2. IOC 误报会抬高告警噪音，需先用自有数据验证阈值。

**启用匹配（不联网，仅用手动/种子 IOC）：**

```bash
# 后端环境变量
AUDIT_THREAT_INTEL_ENABLED=true
AUDIT_TI_MIN_CONFIDENCE=70      # 命中提权最低置信度
AUDIT_TI_MIN_RISK=60            # 命中提权最低风险分
AUDIT_TI_DEDUP_WINDOW=300       # 去重窗口秒
```

重启后端，在「威胁情报 → IOC 指标库」批量导入或新增 IOC，匹配缓存每 60 秒自动刷新（也可点「重建匹配缓存」立即生效）。

**启用自动拉取（需联网，务必先放通出站白名单）：**

```bash
# 1) 放通实际使用的情报源域名（按充分必要原则，只放启用源）
vi deploy/security/egress/egress-whitelist.conf
#   在 ALLOWED_DOMAINS 追加：urlhaus.abuse.ch feodotracker.abuse.ch sslbl.abuse.ch www.cisa.gov
cd deploy/security/egress
./refresh-egress-domains.sh          # 解析域名写入 ipset
./apply-egress-whitelist.sh --dry-run # 先预览
./apply-egress-whitelist.sh --apply   # 需 root 实际下发

# 2) 打开后端自动拉取
AUDIT_TI_FEED_PULL=true

# 3) 页面「情报源」页签启用需要的源，点「拉取」验证
```

> 也可以在页面点「拉取」手动触发单个源，无需开启自动拉取；但依然要求白名单已放通。

---

## 三、免费情报源清单（个人开发者可用）

| 源 | 地址 | key | 限制 | 产出 |
|---|---|---|---|---|
| abuse.ch URLhaus | `https://urlhaus.abuse.ch/downloads/csv_recent/` | 无需 | 无限制 | 恶意 URL |
| abuse.ch Feodo | `https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt` | 无需 | 无限制 | 木马 C2 IP |
| abuse.ch SSLBL | `https://sslbl.abuse.ch/blacklist/sslipblacklist.csv` | 无需 | 无限制 | 恶意 SSL IP |
| CISA KEV | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | 无需 | 无限制 | 已利用漏洞目录 |
| MITRE ATT&CK | `https://github.com/mitre/cti`（STIX 2.1） | 无需 | 无限制 | 战术/技术（映射用） |
| AlienVault OTX | `https://otx.alienvault.com/api/v1/pulses/subscribed` | 免费注册 | 30 req/min | 社区 IOC |
| AbuseIPDB / VirusTotal | 官方 API | 免费注册 | 1000次/天 / 4次每分钟 | IP/哈希信誉 |

> 微步 X 情报社区、奇安信威胁情报中心也有免费额度，但主要面向账号与企业认证；
> 本方案优先选 abuse.ch 系列（免 key、无限制、适合个人与自建），OTX 作为可选增强。

**关于 CISA KEV**：该源是 CVE 目录而非直接 IOC，解析器保守地不凭空造指标，预留了扩展点。

---

## 四、架构与数据流

```
采集/归一化 → IngestPipeline.ingest()
                 ├─→ RingBuffer → Kafka → MySQL 落库（既有链路不变）
                 ├─→ RuleEngine.evaluateAsync（既有规则引擎不变）
                 └─→ ThreatIntelService.onLog（P0，异步、开关控制）
                        ├─ IocMatcher 内存快照匹配（精确 + 域名后缀）
                        ├─ 命中 → ioc_hit 留痕
                        └─ 达阈值且未去重 → AlertService.createAlert（提权告警）

定时（仅 web 进程）：
  - 每 60s 刷新匹配缓存
  - 每 60s 拉取启用的情报源（默认关）
  - 每日 03:20 清理过期命中记录
```

**关键安全约束（全部保留）：**

- 情报拉取统一走 `SsrfSafeHttpClient`（自定义 DNS + 校验连接 IP + 禁重定向），防 DNS rebinding / SSRF；
- 出站域名还需在网络层白名单放通（纵深防御）；
- 提权去重的失败回滚与规则引擎一致（占位失败时释放，避免窗口内告警永久丢失）；
- 所有外部响应解析有长度上限（单行 2KB、总 20 万行、JSON 10 万 IOC），防恶意超大响应。

---

## 五、接口一览

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/threat-intel/iocs` | IOC 分页查询 |
| POST | `/api/threat-intel/iocs` | 新增 IOC |
| DELETE | `/api/threat-intel/iocs/{id}` | 删除 IOC |
| POST | `/api/threat-intel/iocs/import` | 批量导入（text/csv/json） |
| GET | `/api/threat-intel/feeds` | 情报源列表 |
| POST | `/api/threat-intel/feeds` | 保存情报源 |
| PUT | `/api/threat-intel/feeds/{id}/toggle` | 启用/停用 |
| POST | `/api/threat-intel/feeds/pull/{code}` | 手动拉取单个源 |
| GET | `/api/threat-intel/hits` | 命中记录分页 |
| GET | `/api/threat-intel/overview` | 总览 + ATT&CK 覆盖度 |
| GET | `/api/threat-intel/attack-tactics` | 14 战术列表 |
| POST | `/api/threat-intel/refresh` | 立即重建匹配缓存 |

权限：查询类 `ADMIN/SYS_ADMIN/SEC_ADMIN/AUDITOR`，变更类 `ADMIN/SYS_ADMIN/SEC_ADMIN`。

---

## 六、数据库变更

`infra/mysql/init/schema.sql` 末尾新增（全部幂等，老库可重复执行）：

- `threat_ioc`：IOC 指标表，唯一键 `(ioc_type, ioc_value, deleted)`；
- `threat_feed`：情报源配置表，默认 `enabled=0`；
- `ioc_hit`：命中记录表；
- `security_rule` 幂等新增 `attack_tactic` / `attack_technique` / `attack_tactic_name` 三列 + 索引；
- 内置规则按分类自动映射 ATT&CK，老库通过 `backfillAttackTactic()` 幂等回填。

**老库升级**：重新执行 `schema.sql` 即可（`CREATE TABLE IF NOT EXISTS` + `information_schema` 判列 ALTER），不会破坏现有数据。

---

## 七、验证结果

- 后端全量测试：**112 个用例，110 通过，2 个真实 ES 用例按开关跳过，BUILD SUCCESS**
  - 新增 22 个：`IocNormalizerTest`(5) / `IocMatcherTest`(7) / `FeedParserTest`(6) / `AttackTacticTest`(4)
  - 覆盖：归一化与类型识别、精确/后缀/置信度/去重匹配、四种解析格式、14 战术映射完整性
- `mvn package` 成功，jar 约 102MB；前端 `npm run build` 成功（ThreatIntel 页面已产出）。
- 当前为 Windows 环境且无 Docker：未做真实情报源联网拉取的端到端验证（需在测试环境放通白名单后按第二节步骤验证）。默认关闭状态下，既有采集/检索/告警链路测试全部通过，无回归。

---

## 八、下一级预告（P1）

分布式检索与存储扩展：ES 分片/副本策略 + 索引生命周期模板落地（替换僵尸 ILM 文档）、并行分片聚合、
MySQL（元数据/配置）与 ES（全文/检索）职责边界固化、容量规划与压测脚本。
