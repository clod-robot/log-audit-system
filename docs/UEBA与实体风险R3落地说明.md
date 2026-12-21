# UEBA 与实体风险（R3）落地说明

> 对应差距审查 [R3](./一流SIEM差距审查与AI提示词.md)：实体风险分、行为模型扩展（可插拔 SPI）、风险传播、训练调度与模型参数审计、前端实体风险榜与因子明细。
> 硬约束保持：不回退安全基线；不破坏双版本检索（本阶段功能不依赖 ES，MySQL / ES 两种引擎部署下行为一致）；无演示桩 / 无硬编码样例；单节点不扩容。

---

## 0. 一览

| 能力 | 后端入口 | 前端入口 | 权限 |
|---|---|---|---|
| 实体风险榜分页 | `GET /api/ueba/risk/entities` | 行为分析 → 实体风险榜 | ADMIN / SEC_ADMIN / AUDITOR / AUDIT_ADMIN |
| 实体风险 TOP N | `GET /api/ueba/risk/top` | 同上（接口） | 同上 |
| 实体风险因子明细 | `GET /api/ueba/risk/detail?entityType=&entityValue=` | 实体风险榜 → 因子明细抽屉 | 同上 |
| 实体风险总览 | `GET /api/ueba/risk/summary` | 实体风险榜顶部卡片 | 同上 |
| 手动重算风险快照 | `POST /api/ueba/risk/recalc` | 实体风险榜 → 重新计算风险 | ADMIN / SEC_ADMIN |
| 行为模型列表 | `GET /api/ueba/models` | 行为分析 → UEBA 行为模型 | ADMIN / SEC_ADMIN / AUDITOR / AUDIT_ADMIN |
| 手动训练全部模型 | `POST /api/ueba/models/train` | UEBA 行为模型 → 训练 UEBA 模型 | ADMIN / SEC_ADMIN |
| 启用/停用模型 | `PUT /api/ueba/models/{code}/toggle?enabled=` | UEBA 行为模型 → 启用开关 | ADMIN / SEC_ADMIN |
| 模型状态分页（审计） | `GET /api/ueba/models/{code}/states` | UEBA 行为模型 → 状态 | ADMIN / SEC_ADMIN / AUDITOR / AUDIT_ADMIN |

新增代码包：`com.audit.ueba`（`UebaProperties`、`RiskScoringService`、`EntityRiskService`、`UebaModelService`、`UebaController`）与 `com.audit.ueba.model`（`BehaviorModel` SPI、`BehaviorSignal`、`UebaStates`、`Params`、`PeerGroupModel`、`SeasonalEwmaModel`、`FirstSeenModel`、`RareComboModel`）。
新增实体/Mapper：`UebaModel`、`UebaModelState`、`EntityRiskSnapshot` 及对应 Mapper（XML），`UebaMapper`（训练聚合 SQL）；既有 Mapper 追加 4 个只读信号查询（`AlertEventMapper.selectRiskSignals`、`IocHitMapper.selectSince`、`BehaviorAnomalyMapper.selectSince`、`ResponseExecutionMapper.selectRiskSignals`）与 `BehaviorBaselineService` 同级的实时检测钩子（`LogServiceImpl.detectBaseline` 追加 `UebaModelService.detectAsync`）。

---

## 1. 实体风险分

### 1.1 实体与信号来源

四类实体：`USER`（账号）/ `HOST`（主机名，取告警 assetName、日志 hostName）/ `IP`（sourceIp、destIp）/ `ASSET`（资产标识，取告警 assetName、日志 hostName，与 HOST 同值但独立计分，便于资产视角查看）。

| 信号 | 来源表（时间窗内，按 create_time 过滤，倒序，单类上限 `risk-max-signals`） | 映射实体 |
|---|---|---|
| 告警 | `alert_event` | sourceIp→IP、destIp→IP、userName→USER、assetName→HOST 与 ASSET |
| 威胁情报命中 | `ioc_hit` | sourceIp/destIp→IP、userName→USER、hostName→HOST 与 ASSET |
| 行为异常 | `behavior_anomaly`（含旧 4 维基线异常与 R3 新模型异常） | subjectType USER→USER；ASSET/HOST→HOST 与 ASSET；IP→IP |
| 响应动作 | `response_execution` JOIN `alert_event`（取关联告警实体） | 同告警 |

信号时间取 `event_time`（缺失回退 `create_time`）。

### 1.2 权重与时间衰减

| 因子 | 原始分（单条信号） |
|---|---|
| `ALERT` 告警 | 按 `threat_level`：1级=2、2级=6、3级=10、4级=16、5级=24（空/越界收敛到 1~5 级） |
| `IOC` 威胁情报命中 | `15 + riskScore × 0.25`，上限 40（`riskScore` 为空按 0） |
| `BEHAVIOR` 行为异常 | `deviationScore × 0.3`（0~100 → 0~30） |
| `RESPONSE` 响应动作 | 成功（status=1）=8，未成功=4 |
| `PROPAGATION` 风险传播 | 源实体得分 × `propagation-factor`（默认 0.5），单目标上限 `propagation-max-score`（默认 40） |

衰减：`weight = 0.5 ^ (信号年龄小时 / half-life-hours)`（默认半衰期 24 小时；未来时间/时钟漂移按 1 计；半衰期 ≤0 不衰减）。
因子得分 = `Σ 原始分 × 衰减权重`（保留两位小数）；`综合分 = min(100, round(Σ 各因子得分))`，写入 `risk_score`（整数）。
等级 `risk_level`：`≥80 CRITICAL`、`≥60 HIGH`、`≥40 MEDIUM`、`≥20 LOW`、`>0 INFO`、`0 NONE`。

评分逻辑为纯函数 `RiskScoringService.scoreEntity(signals, now, halfLifeHours)`，单测覆盖衰减（24h→0.5、48h→0.25、未来→1）、各级权重、上限截断、传播因子重算。

### 1.3 可解释性

`entity_risk_snapshot.factors_json` 结构：

```json
{
  "halfLifeHours": 24,
  "windowHours": 24,
  "weights": {
    "alertByLevel": "1级=2,2级=6,3级=10,4级=16,5级=24",
    "ioc": "15+riskScore*0.25（上限40）",
    "behavior": "deviationScore*0.3",
    "response": "成功=8,未成功=4",
    "propagation": "源得分*0.5（单目标上限40）"
  },
  "items": [
    {"type": "ALERT", "label": "告警", "rawScore": 34.0, "score": 29.0, "count": 2, "detail": "5级×1、3级×1"},
    {"type": "PROPAGATION", "label": "风险传播", "rawScore": 36.0, "score": 36.0, "count": 1,
     "detail": "USER:alice 得分72.0×0.5=36.0"}
  ]
}
```

前端「因子明细」抽屉展示 `items` 表与 `weights` 口径；列表接口不回传 `factors_json` 以减小载荷。

---

## 2. 风险传播（一跳）

- 关系边来源：时间窗内告警/响应信号中的共现实体 —— `USER(userName) → HOST(assetName)`、`HOST(assetName) → IP(destIp)`。
- 规则：仅当源实体**基础分**（未叠加传播分）≥ `propagation-min-source-score`（默认 25）时向外传播；每个源按「共现次数降序 + 目标类型/标识升序」取前 `propagation-max-targets`（默认 10）个目标；`贡献 = 源基础分 × propagation-factor`；同一目标多源求和后截断至 `propagation-max-score`（默认 40）。
- 传播只发生一跳：源集合与源得分在传播前固定为基础分快照，目标获得传播分后不再作为源向外扩散（防止环与链式放大）。目标若本来无基础分，则仅以传播分建立快照。
- 开关：`audit.ueba.propagation-enabled`；关闭后快照只含基础四类因子。
- 写入：传播结果直接计入 `entity_risk_snapshot.propagation_score` 与 `factors_json` 的 `PROPAGATION` 因子。

---

## 3. 行为模型扩展（SPI）

### 3.1 SPI 接口

`com.audit.ueba.model.BehaviorModel`：

```java
String code(); String name(); String type();
Map<String,Object> defaultParams();
TrainResult train(LocalDateTime from, LocalDateTime to, Map<String,Object> params); // 产出 List<UebaModelState>
List<BehaviorSignal> detect(AuditLog log, Map<String,Object> params);                 // 实时检测，0..N 信号
record TrainResult(List<UebaModelState> states, long sampleCount, boolean ready, String remark) {}
```

任何实现类注册为 Spring Bean 即自动加入 `UebaModelService`（按 `code` 排序训练/检测）；`ueba_model` 表首次访问时自动初始化默认行（`enabled=1, status=UNTRAINED, version=0, params_json=默认参数`）。

### 3.2 四个内置可离线模型

| code | 名称 | 训练数据（`UebaMapper`，均按 log_time 窗口聚合） | 状态键（`ueba_model_state`） | 检测逻辑 | 默认参数 |
|---|---|---|---|---|---|
| `PEER_GROUP` | Peer Group 同伴组对比 | 用户×日 操作量 | `GROUP / ALL_USERS / daily_count / ""`：stat_mean=同伴组均值、stat_var=方差、sample_count=活跃用户数 | 用户近 24h 操作条数 `count`，`z=(count-mean)/std`；`count≥minDailyCount` 且 `z>zThreshold` 产出信号：`60 + (z-threshold)*8`（上限 100） | `minDaysPerUser=3, minUsers=20, zThreshold=3.0, minDailyCount=10, windowHours=24, scoreBase=60, scoreSlope=8` |
| `SEASONAL_EWMA` | 时序季节基线(EWMA) | 用户×小时(0-23)×日 操作量 | `USER / 用户 / hourly_count / 小时`：stat_mean=EWMA 均值、stat_var=EWMA 方差、sample_count=天数 | 取当前小时桶，`value=该用户当前小时已入库条数`，`std=max(sqrt(var), max(1, mean*0.1))`，`z=(value-mean)/std`；`value≥minCount` 且 `z>zThreshold` 产出信号：`60+(z-threshold)*8` | `alpha=0.3, minSamples=7, zThreshold=3.0, minCount=3, scoreBase=60, scoreSlope=8` |
| `FIRST_SEEN` | 首次出现关系 | 用户→主机、用户→来源 IP 的出现次数与首次时间 | `USER / 用户 / LOGIN_HOST 或 LOGIN_IP / 主机或IP`：stat_mean=出现次数、state_json 含 firstTime | 状态不存在即视为首次：产出 `首次登录主机`（score 65）或 `首次使用来源IP`（score 60）信号，并**在线写入一条状态**使同一关系后续不再触发（下次训练全量重建） | `minPairs=20, hostScore=65, ipScore=60` |
| `RARE_COMBO` | 稀有进程/端口组合 | 主机×进程名（`extra_json.process / processName / process_name / image`，缺失回退 `event_name`）、主机×目的端口 的出现次数 | `HOST / 主机 / PROCESS 或 PORT / 进程名或端口`：stat_mean=出现次数、stat_var=该主机总量 | 仅对已建模主机（状态表存在该主机任一状态）生效；进程/端口状态不存在 → 稀有（历史未见）；存在时同步判定：`总量≥minHostTotal && 次数≤rareMaxCount && 次数/总量<rareRatio` → 稀有。进程 score 55、端口 score 50 | `rareMaxCount=5, rareRatio=0.005, minHostTotal=50, minStates=20, processScore=55, portScore=50` |

EWMA 递推：`mean_t = mean_{t-1} + α(x - mean_{t-1})`，`var_t = (1-α)(var_{t-1} + α(x - mean_{t-1})²)`，按日期升序；`α ∉ (0,1)` 回退 0.3。

信号统一落 `behavior_anomaly`：`dimension=模型编码`、`subject_type=USER|ASSET`、`subject_key=用户/主机`、`anomaly_type`、`deviation_score`、`actual_value`、`expected_value`、`detail_json`，按 `模型+主体+异常类型+日志日期` 在 Redis 去重（6 小时 TTL）。既有 `GET /api/behavior/anomalies` 的 `dimension` 过滤已扩展支持这 4 个新维度，前端异常表 `dimText` 同步展示。

### 3.3 训练调度、冷启动与审计

- 定时：`@Scheduled(cron = "${audit.ueba.train-cron}")`，默认**每天 02:20**（单节点 10M 日增规模下避免每小时对 14 天窗口聚合；可通过 `AUDIT_UEBA_TRAIN_CRON` 调整）。仅 `RoleGuard.isWeb()` 且 `enabled=true`、`train-enabled=true` 执行，`trained_by=SCHEDULER`。
- 手动：`POST /api/ueba/models/train` 立即同步训练，`trained_by=当前登录用户`。
- 冷启动策略：`READY` 需同时满足 —— 模型自身 `ready=true`（如 Peer Group 活跃用户数 ≥ minUsers 且方差 >0；FIRST_SEEN 关系对数 ≥ minPairs；RARE_COMBO 状态数 ≥ minStates；EWMA 至少一个小时桶样本天数 ≥ minSamples）**且** `sampleCount ≥ cold-start-min-samples`（默认 20）**且** `stateCount > 0`；否则 `COLD_START`（remark 记录原因）。只有 `enabled=1 且 status=READY` 的模型参与实时检测；未训练/冷启动/失败/停用模型不产出任何信号。
- 每次训练：先清空该模型旧状态（`DELETE FROM ueba_model_state WHERE model_code=?`，派生数据可重建）→ 训练 → 分批（500/批）`INSERT ... ON DUPLICATE KEY UPDATE` 写入 `ueba_model_state` → 更新 `ueba_model`（`status / params_json / sample_count / state_count / version=旧版+1 / train_window_start / train_window_end / trained_at / trained_by / remark`）。训练异常只影响该模型（`status=FAILED`，版本号不递增），其余模型继续。
- 实时检测：`LogServiceImpl` 入库后 `detectBaseline` 除旧基线外调用 `UebaModelService.detectAsync(log)`，提交到 `ThreadPoolManager.getAlertPool()`（队列拒绝/异常静默，不影响入库）；模型配置缓存 30 秒（训练/启停后立即刷新），避免每条日志查库。
- 模型状态可通过 `GET /api/ueba/models/{code}/states` 分页审计（主体/特征/分桶/均值/方差/样本数/最近时间）。

---

## 4. 数据模型

### 4.1 新增表（幂等 DDL，见 `infra/mysql/init/schema.sql` 末尾 R3 段；不改动既有表结构）

| 表 | 关键列 | 索引 |
|---|---|---|
| `ueba_model` | `model_code`、`model_name`、`model_type`、`enabled`、`status`(UNTRAINED/COLD_START/READY/FAILED)、`params_json`、`sample_count`、`state_count`、`version`、`train_window_start/end`、`trained_at`、`trained_by`、`remark`、审计列 | `uk_model_code(model_code, deleted)` |
| `ueba_model_state` | `model_code`、`entity_type`、`entity_value`、`feature`、`bucket`、`stat_mean`、`stat_var`、`sample_count`、`state_json`、`last_time`、审计列 | `uk_model_state(model_code, entity_type, entity_value, feature, bucket, deleted)`、`idx_model_entity(model_code, entity_type, entity_value)` |
| `entity_risk_snapshot` | `entity_type`、`entity_value`、`risk_score`、`risk_level`、`alert_score`、`ioc_score`、`behavior_score`、`response_score`、`propagation_score`、`factors_json`、四类 `*_count`、`last_signal_time`、`calc_time`、审计列 | `uk_risk_entity(entity_type, entity_value, deleted)`、`idx_risk_score(deleted, risk_score, calc_time)`、`idx_risk_calc(calc_time)` |

快照表为「最新视图」：每次重算以同一 `calc_time` 批量 upsert，随后 `DELETE FROM entity_risk_snapshot WHERE calc_time < #{batchTime}` 清理已不再产生信号的旧实体（崩溃时旧行仍在，下次成功重算统一清理）。

### 4.2 容量估算（单节点，日增 1000 万条基准；假设：活跃用户 500、主机 200、每用户关系对约 20、每主机进程×端口组合约 200）

| 表 | 行数估算 | 单行估算 | 占用 |
|---|---|---|---|
| `ueba_model` | 4 | ~0.6 KB | 可忽略 |
| `ueba_model_state` | 500×24（EWMA）+ 500×20（FIRST_SEEN）+ 200×200（RARE_COMBO）≈ 62,000 | ~0.5 KB | ~30–40 MB（含索引，随全量重建覆盖，不累积） |
| `entity_risk_snapshot` | 窗口内活跃实体约 1 万 | ~2 KB（`factors_json` 约 1 KB） | ~20 MB（每批覆盖并清理旧行，不随天数增长） |

新增存储合计 < 100 MB，不随留存天数线性增长。**主要成本在训练 SQL**：默认每天一次、14 天窗口（约 1.4 亿行）上的 6 条 `GROUP BY` 聚合，建议放在低峰（02:20）并监控慢查询；若单节点压力大，可把 `train-lookback-days` 降至 7（EWMA 的 `minSamples` 同步下调）。风险评分重算每 5 分钟读取四类信号（单类上限 2 万行）并覆盖写快照，内存中计算。

---

## 5. 配置项（`application.yml` 与 `infra/.env.example` 同步）

| 配置键 | 环境变量 | 默认 | 说明 |
|---|---|---|---|
| `audit.ueba.enabled` | `AUDIT_UEBA_ENABLED` | `true` | 总开关：false 时不做实时模型检测、不定时训练/重算，手动 train/recalc 返回 400 |
| `audit.ueba.risk-window-hours` | `AUDIT_UEBA_RISK_WINDOW_HOURS` | `24` | 风险计算时间窗（小时） |
| `audit.ueba.half-life-hours` | `AUDIT_UEBA_HALF_LIFE_HOURS` | `24` | 时间衰减半衰期（小时） |
| `audit.ueba.propagation-enabled` | `AUDIT_UEBA_PROPAGATION_ENABLED` | `true` | 是否启用一跳传播 |
| `audit.ueba.propagation-factor` | `AUDIT_UEBA_PROPAGATION_FACTOR` | `0.5` | 传播系数 |
| `audit.ueba.propagation-min-source-score` | `AUDIT_UEBA_PROPAGATION_MIN_SOURCE_SCORE` | `25` | 源实体基础分低于该值不传播 |
| `audit.ueba.propagation-max-score` | `AUDIT_UEBA_PROPAGATION_MAX_SCORE` | `40` | 单目标传播分上限 |
| `audit.ueba.propagation-max-targets` | `AUDIT_UEBA_PROPAGATION_MAX_TARGETS` | `10` | 每源最多传播目标数 |
| `audit.ueba.risk-max-signals` | `AUDIT_UEBA_RISK_MAX_SIGNALS` | `20000` | 单类信号单次重算读取上限（达到即 `truncated=true`） |
| `audit.ueba.train-lookback-days` | `AUDIT_UEBA_TRAIN_LOOKBACK_DAYS` | `14` | 模型训练窗口（天） |
| `audit.ueba.cold-start-min-samples` | `AUDIT_UEBA_COLD_START_MIN_SAMPLES` | `20` | 冷启动最少样本量 |
| `audit.ueba.train-enabled` | `AUDIT_UEBA_TRAIN_ENABLED` | `true` | 是否启用定时训练 |
| `audit.ueba.train-cron` | `AUDIT_UEBA_TRAIN_CRON` | `0 20 2 * * ?` | 训练 cron（仅 web 进程） |
| `audit.ueba.risk-refresh-seconds` | `AUDIT_UEBA_RISK_REFRESH_SECONDS` | `300` | 风险快照定时重算间隔（秒，首次延迟同值） |

模型阈值参数不在 yml，而落在 `ueba_model.params_json`（默认值来自各模型 `defaultParams()`，训练时合并写回；修改可先更新该行 `params_json` 再触发训练，变更受 `version / trained_at / trained_by` 审计）。

---

## 6. 前端

`views/BehaviorAnalysis.vue`（路由 `/behavior`）在原有「异常行为事件」「行为基线建模」两个标签页前新增：
- **实体风险榜**：6 张概览卡（实体总数 / 高危及以上 / 严重 ≥80 / 中危 40-59 / 最高分 / 最近计算）、筛选（实体类型、最低分、关键词）、风险分进度条 + 等级标签 + 告警/情报/行为/响应/传播五列因子分、最近信号时间；「重新计算风险」按钮（确认后调用 `POST /api/ueba/risk/recalc` 并提示实体数/传播数/耗时）；「因子明细」抽屉展示快照字段、因子贡献表（原始分/衰减后/条数/明细）与权重口径。无快照时提示可手动重算或等待定时任务。
- **UEBA 行为模型**：模型表（名称/编码、状态标签、启用开关、样本量、状态数、版本、最近训练、训练人、说明）、「训练 UEBA 模型」按钮、单模型「状态」对话框（分页+关键词查询模型状态）。
- 异常事件维度筛选项与 `dimText` 增加 4 个新模型维度；`api/index.js` 新增 `uebaApi`。

---

## 7. 测试与验证

### 7.1 自动化测试（已执行）

新增测试类：`RiskScoringServiceTest`、`EntityRiskServiceTest`、`UebaModelServiceTest`、`model/PeerGroupModelTest`、`model/SeasonalEwmaModelTest`、`model/FirstSeenModelTest`、`model/RareComboModelTest`，并在 `ControllerAuthorizationTest` 增加 UEBA 接口权限断言。

- 定向运行 R3 新增测试：**45 用例全部通过**（评分 7、风险服务 12、模型编排 8、四个模型 4+5+4+5、权限 1）
- 全量 `mvn -o test`：**272 用例，0 失败 0 错误，跳过 2**（`EsLiveSwitchIntegrationTest` 需真实 ES），BUILD SUCCESS
- `mvn -o -DskipTests package`：BUILD SUCCESS，`backend/target/log-audit-system-1.0.0.jar`（106,494,626 字节）
- `frontend` `npm run build`：✓ built in 14.82s（仅 chunk 体积告警）

### 7.2 动态验证清单（本机无 MySQL / ES / Docker，需在测试环境逐项执行）

前置：执行最新 `infra/mysql/init/schema.sql`（重复执行验证幂等），启动后端（web 角色）。以下 `curl` 以 `$TOKEN` 表示管理员 JWT、`$BASE=http://127.0.0.1:8080/api`。

| # | 场景 | 操作 | 预期 |
|---|---|---|---|
| 1 | DDL 幂等 | 已初始化库再次执行 schema.sql | 无报错；`ueba_model`、`ueba_model_state`、`entity_risk_snapshot` 及索引存在 |
| 2 | 模型默认行 | `GET $BASE/ueba/models` | 返回 4 个模型（FIRST_SEEN / PEER_GROUP / RARE_COMBO / SEASONAL_EWMA），`status=UNTRAINED, enabled=1, version=0`，`paramsJson` 含默认参数；再次调用不重复插入 |
| 3 | 冷启动（空库） | 空日志库执行 `POST $BASE/ueba/models/train` | 4 个模型 `status=COLD_START`（remark 写明样本不足/活跃用户不足等），`version=1`，`trainedBy` 为当前用户；`stateCount=0` 或仅有状态但样本未达阈值 |
| 4 | 冷启动不告警 | 冷启动后写入一条含用户/主机/来源IP 的新日志 | `behavior_anomaly` 不出现 `FIRST_SEEN` 等新维度记录；`/api/metrics` 正常 |
| 5 | 构造数据后训练 READY | 使测试库具备 ≥20 个活跃用户 × ≥3 天日志、≥20 条用户-主机/IP 关系、≥20 条主机进程/端口状态、某用户某小时 ≥7 天样本；`POST $BASE/ueba/models/train` | 对应模型 `status=READY`，`stateCount/sampleCount` 与数据规模一致；`ueba_model_state` 各模型状态键符合 §3.2（可 `GET $BASE/ueba/models/{code}/states` 抽查） |
| 6 | First-Seen 检测 | READY 后向日志源写入：已有用户 alice 首次出现在新主机 `new-host-01`（含新来源 IP） | 秒级出现 `behavior_anomaly`：`dimension=FIRST_SEEN`、`anomaly_type=首次登录主机`（subject_key=alice、deviation_score=65）及 `首次使用来源IP`（60）；`ueba_model_state` 新增 `LOGIN_HOST/new-host-01` 行；同用户同主机再写日志不再新增同类异常（Redis 去重 + 在线状态） |
| 7 | Peer Group 检测 | 让用户 bob 近 24h 日志量远超同伴组均值（z>3 且 ≥10 条）后写入 bob 一条日志 | `behavior_anomaly`：`dimension=PEER_GROUP`、`anomaly_type=同伴组偏离-操作量`，`detail_json` 含 count/peerMean/peerStd/z；`GET $BASE/behavior/anomalies?dimension=PEER_GROUP` 可查 |
| 8 | EWMA 检测 | 选某用户当前小时操作量远高于其该小时 EWMA 基线（z>3 且 ≥3 条）后写入日志 | `behavior_anomaly`：`dimension=SEASONAL_EWMA`、`anomaly_type=时序基线偏离-小时操作量`，detail 含 hour/value/ewmaMean/std/z/alpha/samples |
| 9 | 稀有进程/端口 | 对已建模主机写入含 `extra_json={"process":"x-rare"}` 或稀有 `dest_port` 的日志 | `behavior_anomaly`：`dimension=RARE_COMBO`，`anomaly_type=稀有进程组合/稀有端口组合`；写入常见进程（如 nginx）与常用端口不产生信号；未建模主机不产生信号 |
| 10 | 风险重算与因子 | 造窗口内数据（含多条不同级别告警 + IOC 命中 + 行为异常 + 响应执行）后 `POST $BASE/ueba/risk/recalc` | 返回 `entities/written/scanned/durationMs/top`；`GET $BASE/ueba/risk/entities` 按分倒序；抽一个实体 `GET $BASE/ueba/risk/detail` 核对：各因子分 = Σ 原始分×0.5^(年龄/半衰期)，综合分 = min(100, round(Σ))；`factors_json` 含权重口径与明细 |
| 11 | 风险传播 | 窗口内 2 条告警：`userName=alice, assetName=web-01, destIp=2.2.2.2`；另一条仅 `userName=alice` 使 alice 基础分 ≥25 | `recalc` 返回 `propagatedTargets>0`；`HOST:web-01` 快照 `propagationScore = alice基础分×0.5`，`factors_json` 有 `PROPAGATION` 明细；`ASSET:web-01` 不获得传播分；若 web-01 基础分 < 阈值，则 `IP:2.2.2.2` 不出现 `PROPAGATION` 因子（验证仅一跳） |
| 12 | 上限参数 | 临时将 `AUDIT_UEBA_PROPAGATION_MAX_TARGETS=2`、`AUDIT_UEBA_PROPAGATION_MAX_SCORE=10` 重启后 recalc | 每源最多 2 个目标获得传播分，且任一目标 `propagationScore ≤ 10` |
| 13 | 衰减 | 将 `AUDIT_UEBA_HALF_LIFE_HOURS` 设为 1 重启，对新旧不同时间告警 recalc 对比 | 1 小时前信号贡献约为当前的一半，24 小时前约为 1/2^24（趋近 0） |
| 14 | 快照覆盖与清理 | 把窗口调为 1 小时（`AUDIT_UEBA_RISK_WINDOW_HOURS=1`）等待旧信号出窗后 `recalc` | 仅剩新信号对应实体；无信号实体的旧快照被删除（`select count(*)` 与重算返回 `entities` 一致） |
| 15 | 模型启停/总开关 | `PUT $BASE/ueba/models/FIRST_SEEN/toggle?enabled=false` 后写新关系日志；`AUDIT_UEBA_ENABLED=false` 重启后写日志并调用 `POST /api/ueba/risk/recalc` | 停用后不再产生 FIRST_SEEN 异常（其他 READY 模型不受影响）；总开关关闭后日志不产生新维度异常、手动 recalc 返回 400 |
| 16 | 权限 | 以 VIEWER / OPERATOR 令牌调用 `/api/ueba/risk/entities`、`/api/ueba/models/train`、`/api/ueba/risk/recalc` | 均 403；AUDITOR 可读不可写；ADMIN/SEC_ADMIN 可读写 |
| 17 | 前端 | 打开行为分析页 | 默认显示「实体风险榜」，概览卡/表格/因子明细抽屉/重算按钮可用；「UEBA 行为模型」可训练、切换启用、查看状态；异常事件可按 4 个新维度筛选 |
| 18 | 性能观测 | 在生产等量数据（或压测库）执行一次手动训练与一次 recalc | 记录耗时；训练 SQL 无全表锁、慢查询日志可接受；`/api/metrics` 中线程池队列无持续积压（检测任务走 alertPool） |

---

## 8. 已知限制与风险

- 风险快照为「最新视图」：只保留最近一次重算结果，不保留历史趋势曲线（审计需要历史分数时需另建历史表，当前未做）。
- 训练为全窗口聚合（默认 14 天），大库上单次训练耗时可能达分钟级；已把默认调度改为每日 02:20，可调小窗口或错峰。训练与重算均为同步执行，手动接口可能较慢（无异步任务队列）。
- `SEASONAL_EWMA` 检测取的是「当前小时已入库日志量」，重放历史日志（乱序 log_time）时该值反映入库时刻而非日志时间，回放场景可能出现偏差。
- `PEER_GROUP` 以全体活跃用户为同伴组（无部门/角色分组维度），对少数高活跃职能用户易产生基线偏高；可提高 `zThreshold` 或按需扩展 SPI 新模型。
- `FIRST_SEEN` 检测到新关系时会在线写状态（覆盖式学习）：若属于恶意首次登录，仅首次会产出信号；Redis 去重窗口为 6 小时且按天拼 key。训练重建状态会保留窗口内（14 天）关系；更早出现过的关系因超出窗口会被再次视为首次（若业务需要更长记忆，可加大 `train-lookback-days`）。
- `RARE_COMBO` 进程名提取依赖 `extra_json` 中的 process 系列字段或 `eventName`；不同采集器字段不一致时，SQL 与 Java 提取逻辑需同步调整（两处口径：SQL `JSON_VALID` 判定 + 同序字段，Java `RareComboModel.extractProcess`）。
- 风险传播边来自告警/响应共现实体，不是完整访问关系图；没有告警的主机/资源不会被传播（这是有意的成本与误报折衷）。PROPAGATION 目标不继续传播（严格一跳）。
- 行为模型实时检测为异步尽力而为（alertPool 队列满时丢弃），不保证每条日志都被评估；与旧基线检测一致。
- 本机无 MySQL/ES/Docker，§7.2 的 18 项动态场景均**未执行**，需在测试环境验证后再上线；模型阈值（z 阈值、稀有比例、半衰期等）需用真实数据回测校准。
