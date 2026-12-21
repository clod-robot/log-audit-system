# ES 端到端验证清单（R1）

> 适用：测试环境已启动 ES 8.12.2（`AUDIT_SEARCH_ENGINE=elasticsearch`）与后端。
> 每步给出**命令 + 预期**；任一步不符即停，记录输出。本机 Windows 无 ES/Docker，以下步骤未在本机执行，属测试环境待执行项。
>
> 变量约定：
> ```bash
> ES=http://localhost:9200            # ES 地址（开安全认证时加 -u elastic:$ES_ELASTIC_PASSWORD）
> API=http://localhost:8080/api        # 后端地址
> JWT=<管理员登录后的 token>           # 或 curl -u 不支持时用浏览器 devtools 复制
> ALIAS=audit-log-fulltext
> ```

## 1. 启动就绪（ensureReady + ILM + 别名 + 字段治理）

```bash
curl -s "$ES/_ilm/policy/${ALIAS}-ilm" | python3 -m json.tool | head -30
curl -s "$ES/_cat/indices/${ALIAS}-*?v&h=index,health,docs.count,store.size,pri,rep"
curl -s "$ES/_cat/aliases/${ALIAS}*?v"
curl -s -H "Authorization: Bearer $JWT" "$API/search/es/status" | python3 -m json.tool
```
预期：
- 存在策略 `${ALIAS}-ilm`，`phases` 含 `hot`（0ms，set_priority）与 `delete`（`365d`）。
- `_cat/indices` 有本周索引 `audit-log-fulltext-<analyzer>-<yyyy>Www-<HHmmss>`，`pri=3`、`rep=0`。
- `_cat/aliases` 两行：`${ALIAS}` → 周索引（读别名）；`${ALIAS}-write` → 周索引且 `is_write_index=true`。
- `/search/es/status` 含 `alias`、`writeAlias`、`indices`（非空）、`currentWeek`，以及 R1 新增的 `fieldCount`（>0）、`fieldLimit`（200）、`fieldUsagePct`、`fieldWarning=false`。

## 2. 写入链路（双写 + 写别名）

```bash
# 用一个 HTTP 数据源令牌写入 200 条
python3 tools/bench/bench.py write --base-url http://localhost:8080 --ingest-token "$INGEST_TOKEN" --total 200 --batch-size 100 --concurrency 2
sleep 2
curl -s "$ES/${ALIAS}-*/_count" ; echo
curl -s "$ES/_cat/indices/${ALIAS}-*?v&h=index,docs.count,store.size"
```
预期：写入子命令输出 `ok>0, failed=0, acceptedItems=200`；`_count` 的 count ≥ 200 且与周索引 `docs.count` 一致；无 `index_not_found` 或 `errors:true` 告警（后端日志 `[ES索引]` 无 WARN）。

## 3. 新建索引模板治理项生效（R1）

```bash
curl -s "$ES/${ALIAS}-*/_settings?filter_path=*.settings.index.mapping.total_fields.limit,*.settings.index.search.slowlog.threshold.query.warn,*.settings.index.search.slowlog.threshold.fetch.warn,*.settings.index.indexing.slowlog.threshold.index.warn&pretty"
```
预期（只对**本次部署后新建**的周索引成立；存量老索引没有这些键属正常）：`total_fields.limit=200`、`search.slowlog.threshold.query.warn=2s`、`fetch.warn=1s`、`indexing.slowlog.threshold.index.warn=5s`。

## 4. 同周滚动 + 写别名原子切换（用分词器切换触发滚动路径）

> 说明：`rolloverIfNeeded` 在同一 ISO 周且分词器未变时**幂等不新建**（预期行为）；要主动触发滚动，用 `/reanalyze` 切分词器（需已装 IK）或等 ISO 周切换（周一 00:00 后首次 cron，cron 已设为每天 01:05 检查）。

```bash
# 4a) 切换前快照
curl -s "$ES/_cat/aliases/${ALIAS}*?v" ; curl -s "$ES/_cat/indices/${ALIAS}-*?v&h=index,docs.count,store.size,pri"
# 4b) 切换分词器（若未装 IK，改用 ngram→ik_smart 会报“需要插件”，此时跳过 4 并记录环境限制）
curl -s -X POST -H "Authorization: Bearer $JWT" "$API/search/es/reanalyze?analyzer=ik_smart" | python3 -m json.tool
# 4c) 切换后快照
curl -s "$ES/_cat/aliases/${ALIAS}*?v"
curl -s -H "Authorization: Bearer $JWT" "$API/search/es/status" | python3 -c "import sys,json;d=json.load(sys.stdin)['data'];print(d['indices'],d['activeAnalyzer'],d['activeIndex'])"
```
预期：
- 新增一个物理索引（同一周不同 `HHmmss`），analyzer 段为 `ik_smart`；
- 读别名 `${ALIAS}` 同时挂旧索引 + 新索引（历史仍可查）；写别名 `${ALIAS}-write` 只指向新索引（旧的被 remove 且 `is_write_index` 只剩新索引）；
- 再写入 100 条（步骤 2 命令）只让新索引 `docs.count` 增长，旧索引不变；
- 检索新旧时间段都能返回（读别名覆盖两者）。

## 5. `/reanalyze` 与写入/检索并行零停机

```bash
# 后台起一个低并发检索循环，记录失败数
( for i in $(seq 1 60); do python3 tools/bench/bench.py search --base-url http://localhost:8080 --token "$JWT" --range 1d --requests 2 --concurrency 1 --json-out /tmp/s_$i.json >/dev/null 2>&1; done ) &
LOOP=$!
# 触发切换（同上）
curl -s -X POST -H "Authorization: Bearer $JWT" "$API/search/es/reanalyze?analyzer=ngram" ; echo
wait $LOOP
python3 - <<'EOF'
import json,glob
f=sum(json.load(open(p))["failed"] for p in glob.glob('/tmp/s_*.json'))
print("检索循环总失败数 =", f)
EOF
```
预期：循环期间无 5xx / `index_not_found`；`总失败数 = 0`；后端日志无 `ES 检索失败`。

## 6. `/reindex` 全量重建（归档回灌 + MySQL 补尾）

```bash
# 6a) 归档侧：确认 manifest 有活跃归档（一天一个）
mysql -u root -p audit -e "SELECT COUNT(*), MIN(partition_date), MAX(partition_date) FROM log_archive_manifest WHERE status <> 'PURGED'"
# 6b) 触发重建并轮询
curl -s -X POST -H "Authorization: Bearer $JWT" "$API/search/es/reindex" | python3 -m json.tool
watch -n 3 'curl -s -H "Authorization: Bearer '"$JWT"'" '"$API"'/search/es/status | python3 -c "import sys,json;d=json.load(sys.stdin)[\"data\"];print(d[\"phase\"],d[\"processed\"],d[\"message\"],\"archives=\",d[\"archiveArchivesScanned\"],\"skipped=\",d[\"archiveArchivesSkipped\"],\"records=\",d[\"archiveRecords\"])"'
```
预期：
- 阶段依次经过 `PREPARING → BUILDING`（日志出现 `REPLAY_ARCHIVES` 文案）→ `CATCHUP → SWITCHING → RECONCILING → DONE`；
- `archiveArchivesScanned` = manifest 活跃归档数，`archiveRecords` 接近归档总条数；`archiveArchivesSkipped=0`（无损坏时）；
- 完成后 `targetIndex` 成为写别名目标；随机挑一条只在归档里（MySQL 已清理）的日志 `POST /api/logs/search`（带其时间范围）能搜到，且 `_source.eventId` 存在（新归档）或为空（老归档兜底 `_id` 用主键，属预期）。

## 7. 损坏归档跳过（防污染新索引）

```bash
# 7a) 备份并篡改一个归档文件（追加 1 字节即可使 SHA-256 不匹配）
F=$(mysql -u root -p audit -N -e "SELECT storage_path FROM log_archive_manifest WHERE status <> 'PURGED' ORDER BY partition_date LIMIT 1")
cp "$F" /tmp/arc_backup.gz
printf 'x' >> "$F"
# 7b) 重新触发一次重建（或等下一次 /reindex）
curl -s -X POST -H "Authorization: Bearer $JWT" "$API/search/es/reindex" >/dev/null
# 轮询至 DONE 后检查：
#   /search/es/status -> archiveArchivesSkipped >= 1，后端日志出现该归档的校验失败跳过告警
# 7c) 恢复
cp /tmp/arc_backup.gz "$F"
```
预期：损坏归档被跳过（`archiveArchivesSkipped≥1`），重建仍能 `DONE`，新索引中无该归档的脏数据；恢复备份后再次重建可正常回灌该归档。

## 8. ILM 生效确认

```bash
curl -s "$ES/${ALIAS}-*/_ilm/explain?human&pretty" | python3 -c "
import sys,json
d=json.load(sys.stdin)['indices']
for k,v in d.items():
    print(k, v.get('policy'), v.get('phase'), v.get('age'), v.get('action'), v.get('step'))"
```
预期：每个周索引 `policy=audit-log-fulltext-ilm`、`phase=hot`、`step=set_priority`（完成设置优先级后进入 complete 等待 delete 年龄）；若某个索引显示 `managed=false` 或 `error`，记录并检查策略名/创建时间。

## 9. 运行指标端点（R1）

```bash
# 未配 AUDIT_METRICS_TOKEN 时仅回环可访问：
curl -s http://127.0.0.1:8080/api/metrics | grep -E "^audit_(es_search|es_index|pool_queue|jvm_memory)" | head -20
# 已配令牌时：
curl -s -H "Authorization: Bearer $AUDIT_METRICS_TOKEN" http://127.0.0.1:8080/api/metrics | grep audit_es_search
# 反例：错误令牌 / 非回环来源应返回 403
curl -s -o /dev/null -w "%{http_code}\n" -H "Authorization: Bearer wrong" http://127.0.0.1:8080/api/metrics
```
预期：文本含 `TYPE`/`HELP` 行与全部指标；执行步骤 4/5 的检索后 `audit_es_search_requests_total` 增加；`audit_es_search_duration_ms_bucket{le="...}` 单调递增（累计桶）；错令牌返回 403。

## 10. 慢查询与字段数告警检查

```bash
# 临时把 AUDIT_ES_SLOW_QUERY_MS 设为 1 重启后跑一次检索，应产生 WARN 日志和 slow 计数（验证后改回 1000）
curl -s http://127.0.0.1:8080/api/metrics | grep audit_es_search_slow_queries_total
# 字段数：状态接口的 fieldCount/fieldUsagePct；ES 侧核对：
curl -s "$ES/${ALIAS}/_field_caps?fields=*" | python3 -c "import sys,json;print('fields=',len(json.load(sys.stdin)['fields']))"
```
预期：两者字段数一致；`fieldUsagePct = fieldCount*100/fieldLimit`；≥80% 时 `fieldWarning=true` 且每日滚动任务打 `[ES治理]` WARN 日志。
