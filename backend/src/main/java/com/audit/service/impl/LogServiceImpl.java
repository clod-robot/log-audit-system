package com.audit.service.impl;

import com.audit.ueba.UebaModelService;
import com.audit.common.PageResult;
import com.audit.concurrent.MetricsCollector;
import com.audit.concurrent.ThreadPoolManager;
import com.audit.entity.AuditLog;
import com.audit.mapper.AuditLogMapper;
import com.audit.analyze.behavior.BehaviorBaselineService;
import com.audit.mybatis.IdGen;
import com.audit.normalizer.aggregate.LogAggregator;
import com.audit.query.AuditLogQuery;
import com.audit.search.LogIndexWriter;
import com.audit.search.LogSearchEngine;
import com.audit.security.DataScopeHelper;
import com.audit.service.LogService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;

/**
 * 日志服务实现
 * <p>
 * 检索采用「ES 全文检索 + MySQL 结构化过滤」双引擎：
 * - 关键字/全文检索走 Elasticsearch（秒级海量查询）
 * - 精确条件过滤走 MySQL（多条件组合）
 * 生产环境可将全部检索下推至 ES。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class LogServiceImpl implements LogService {

    private final AuditLogMapper auditLogMapper;

    /** 分级分权数据面：行级过滤注入器 */
    private final DataScopeHelper dataScopeHelper;

    /** 行为偏离实时检测（异步执行，失败不影响入库） */
    private final BehaviorBaselineService behaviorBaselineService;

    /** R3 UEBA 行为模型实时检测（异步执行，失败不影响入库） */
    private final UebaModelService uebaModelService;

    /** 重复日志聚合器：Syslog 等旁路通道不经 IngestPipeline，需在此补跑聚合判定 */
    private final LogAggregator logAggregator;

    /** 检索引擎：版本A=MySQL，版本B=Elasticsearch，按 audit.search.engine 切换 */
    private final LogSearchEngine searchEngine;

    /** 二级索引写入器：版本A=no-op，版本B=异步写 ES */
    private final LogIndexWriter indexWriter;

    /** OPT-K1/K2：消费侧专用线程池管理器 */
    private final ThreadPoolManager poolManager;

    /** OPT-K3/K4：无锁指标收集器 */
    private final MetricsCollector metrics;

    /** 与表结构对齐的字段长度上限，超长直接截断，避免整批插入因 Data too long 失败 */
    private static final int L_EVENT_ID = 64;
    private static final int L_LOG_TYPE = 32;
    private static final int L_PROTOCOL = 16;
    private static final int L_VENDOR = 64;
    private static final int L_PRODUCT = 64;
    private static final int L_EVENT_NAME = 128;
    private static final int L_EVENT_CATEGORY = 64;
    private static final int L_IP = 45;
    private static final int L_USER = 64;
    private static final int L_HOST = 128;
    private static final int L_RAW = 16000;
    private static final int L_GEO = 64;
    private static final int L_PARSE_STATUS = 16;
    private static final int L_PARSER_NAME = 32;
    private static final int L_WATERMARK = 64;
    private static final int L_EXTRA = 16000;
    private static final com.fasterxml.jackson.databind.ObjectMapper JSON =
            new com.fasterxml.jackson.databind.ObjectMapper();

    /** 批量插入分片大小：单条 SQL 占位符数量控制在 MySQL 上限内（可配置） */
    @Value("${audit.log.mysql-batch-size:1000}")
    private int batchSize = 1000;

    /** OPT-K1：消费侧解析/实体转换并行化开关（false 回退到优化前串行路径） */
    @Value("${audit.log.consume-enrich-enabled:true}")
    private boolean consumeEnrichEnabled = true;

    /** OPT-K1：并行转换的分片大小（每个任务处理多少条） */
    @Value("${audit.log.consume-enrich-chunk-size:128}")
    private int consumeEnrichChunkSize = 128;

    /** OPT-K2：落库后实时检测开关（默认启用，不关闭检测能力） */
    @Value("${audit.log.consume-detect-enabled:true}")
    private boolean consumeDetectEnabled = true;

    /** OPT-K2：每个检测任务承载的实体数（合并提交，降低任务数） */
    @Value("${audit.log.consume-detect-batch-size:64}")
    private int consumeDetectBatchSize = 64;

    /** OPT-C4：批内主体去重开关（false 回退为逐条检测） */
    @Value("${audit.log.consume-detect-dedupe-enabled:true}")
    private boolean consumeDetectDedupeEnabled = true;

    @Override
    public void saveNormalizedLog(Map<String, Object> record) {
        enrichIfUnparsed(record);
        AuditLog logEntity = toEntity(record);
        auditLogMapper.insert(logEntity);
        // 版本B：MySQL 落库成功后异步写 ES；版本A：no-op
        indexWriter.write(logEntity);
        detectBaseline(logEntity);
    }

    /**
     * 批量保存（Kafka 批量消费）：把 N 次 INSERT 合并为分片批量插入，
     * 减少 MySQL 往返与 binlog/索引写的单条开销。
     *
     * <p>幂等保证：批内按 event_id 去重；跨批/重投由数据库唯一键 uk_event_id +
     * ON DUPLICATE KEY UPDATE 吸收，因此 Kafka 重试、重平衡回放不会产生重复审计日志。</p>
     */
    @Override
    public void saveNormalizedLogBatch(List<Map<String, Object>> records) {
        if (records == null || records.isEmpty()) {
            return;
        }
        metrics.add("logs.consume.records", records.size());
        // OPT-K1：把 CPU 密集的解析补全 + 实体转换按分片并行到 consumeEnrichPool，
        // 结果按下标保序；Kafka 消费线程只承担批内聚合与同步批量落库。
        List<AuditLog> converted = convertRecords(records);
        metrics.add("logs.consume.enriched", converted.size());
        List<AuditLog> entities = new ArrayList<>(records.size());
        // 批内聚合：同一 event_id（重复日志聚合器已让重复项复用 leader 的事件 ID）
        // 不能简单丢弃，必须把重复次数累加到保留实体，否则 repeat_count 会少计。
        java.util.Map<String, AuditLog> retained = new java.util.LinkedHashMap<>(Math.max(16, records.size() * 2));
        for (AuditLog entity : converted) {
            // eventId 为空时 toEntity 已生成随机 UUID，不会误判为重复
            AuditLog existing = retained.get(entity.getEventId());
            if (existing == null) {
                retained.put(entity.getEventId(), entity);
            } else {
                int add = entity.getRepeatCount() == null ? 1 : Math.max(1, entity.getRepeatCount());
                int base = existing.getRepeatCount() == null ? 1 : existing.getRepeatCount();
                existing.setRepeatCount(base + add);
                // 批内合并后以「首条」语义落库：合并结果携带完整计数，走幂等插入。
                // 之所以不保留 aggregateDuplicate：该标记只应对「库中已存在 leader」的
                // 独立重复项使用；若合并结果也走累加，Kafka 重放整批时会二次累加导致计数膨胀。
                existing.setAggregateDuplicate(false);
                if (entity.getLastTime() != null
                        && (existing.getLastTime() == null || entity.getLastTime().isAfter(existing.getLastTime()))) {
                    existing.setLastTime(entity.getLastTime());
                }
            }
        }
        entities.addAll(retained.values());
        if (entities.size() < records.size()) {
            log.debug("批量落库重复聚合: 收到 {} 条, 聚合后 {} 条", records.size(), entities.size());
        }
        // 拆分为「首条/普通日志」与「跨批重复项」两条落库路径：
        //  - 普通：幂等插入，Kafka 重放不会膨胀 repeat_count；
        //  - 重复项：累加 repeat_count 并推进 last_time（leader 已在本批时不会走到这里）。
        List<AuditLog> normal = new ArrayList<>(entities.size());
        List<AuditLog> aggregated = new ArrayList<>();
        for (AuditLog entity : entities) {
            if (Boolean.TRUE.equals(entity.getAggregateDuplicate())) {
                aggregated.add(entity);
            } else {
                normal.add(entity);
            }
        }
        persistChunks(normal, false);
        persistChunks(aggregated, true);
        // 版本B：MySQL 批量落库成功后异步写 ES；版本A：no-op
        indexWriter.writeBatch(entities);
        // OPT-K2：落库全部完成后才按组合并提交检测任务到独立有界池，
        // 消费线程不再同步执行 2×N 次 alertPool 提交，避免与批量落库争用连接池。
        submitDetection(entities);
    }

    /**
     * OPT-K1：把「解析补全 + 实体转换」按分片并行化，结果严格按下标保序。
     *
     * <p>并行安全论证：</p>
     * <ul>
     *   <li>每个 record 是消费批内独立的 {@code Map}（JsonDeserializer 默认 LinkedHashMap），任务间不共享；</li>
     *   <li>{@link LogAggregator} 内部为 {@code ConcurrentHashMap} + CAS 循环 + {@code LongAdder}，
     *       本身按高并发设计（同窗口仅一个 leader，其余复用 leader eventId）；</li>
     *   <li>结果写入按下标预分配的数组而非共享 List，保证与输入同序；
     *       保序是批内 {@code LinkedHashMap} 聚合「首条语义」的前提；</li>
     *   <li>池使用 {@code CallerRunsPolicy}，队列满时由消费线程自己执行该分片，绝不丢日志；</li>
     *   <li>单条异常回退为「不解析、仅按原始字段转换」，与原有尽力而为语义一致，不影响整批。</li>
     * </ul>
     */
    private List<AuditLog> convertRecords(List<Map<String, Object>> records) {
        int n = records.size();
        List<AuditLog> serial = new ArrayList<>(n);
        if (!consumeEnrichEnabled || poolManager == null || n <= 1) {
            for (Map<String, Object> r : records) {
                serial.add(convertOne(r));
            }
            return serial;
        }
        int chunk = Math.max(1, consumeEnrichChunkSize);
        @SuppressWarnings("unchecked")
        AuditLog[] slots = new AuditLog[n];
        List<Future<?>> futures = new ArrayList<>();
        for (int from = 0; from < n; from += chunk) {
            final int start = from;
            final int end = Math.min(from + chunk, n);
            futures.add(poolManager.getConsumeEnrichPool().submit(() -> {
                for (int i = start; i < end; i++) {
                    slots[i] = convertOne(records.get(i));
                }
            }));
        }
        for (Future<?> f : futures) {
            try {
                f.get();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IllegalStateException("消费侧解析转换被中断", e);
            } catch (ExecutionException e) {
                Throwable cause = e.getCause();
                if (cause instanceof RuntimeException re) {
                    throw re;
                }
                throw new IllegalStateException("消费侧解析转换失败", cause);
            }
        }
        for (AuditLog e : slots) {
            if (e != null) {
                serial.add(e);
            }
        }
        return serial;
    }

    /** 单条解析补全 + 实体转换；异常时回退为原始字段转换，不吞掉、不影响整批 */
    private AuditLog convertOne(Map<String, Object> record) {
        try {
            enrichIfUnparsed(record);
        } catch (RuntimeException ex) {
            log.debug("消费侧解析补全异常，回退原始字段: {}", ex.getMessage());
        }
        return toEntity(record);
    }

    /**
     * OPT-K2：按 {@code consumeDetectBatchSize} 把检测合并为少量任务提交到 consumeDetectPool。
     * 任务内仍逐条调用原有 detectAsync（检测能力与语义不变），但提交次数由 2×N 降为 N/组大小，
     * 且被独立有界池削峰，不再与 Kafka 消费线程 / 批量落库争用 alertPool 与数据库连接。
     */
    private void submitDetection(List<AuditLog> entities) {
        if (!consumeDetectEnabled || entities.isEmpty() || poolManager == null) {
            return;
        }
        int group = Math.max(1, consumeDetectBatchSize);
        for (int from = 0; from < entities.size(); from += group) {
            final int start = from;
            final int end = Math.min(from + group, entities.size());
            try {
                poolManager.getConsumeDetectPool().submit(() -> {
                    // OPT-C4：批内按「用户|主机|来源IP|目的端口」去重，同一主体同批只检测一次；
                    // 检测在独立有界池内同步执行，不再向 alertPool 二次提交。
                    java.util.Set<String> seen = consumeDetectDedupeEnabled ? new java.util.HashSet<>() : null;
                    for (int i = start; i < end; i++) {
                        AuditLog e = entities.get(i);
                        if (seen != null && !seen.add(detectSubjectKey(e))) {
                            continue;
                        }
                        detectBaselineSync(e);
                    }
                });
            } catch (RejectedExecutionException e) {
                metrics.add("logs.consume.detect_dropped", end - start);
            }
        }
    }

    /** OPT-C4：批内去重键（主体维度；不改变检测规则，仅同批同主体合并为一次检测） */
    private static String detectSubjectKey(AuditLog e) {
        return String.valueOf(e.getUserName()) + '\u0001' + String.valueOf(e.getHostName()) + '\u0001'
                + String.valueOf(e.getSourceIp()) + '\u0001' + String.valueOf(e.getDestPort());
    }

    /** OPT-C4：独立检测池内同步执行基线 + UEBA 检测（不再二次提交 alertPool） */
    private void detectBaselineSync(AuditLog logEntity) {
        try {
            behaviorBaselineService.detectNow(logEntity);
        } catch (Exception ignored) {
        }
        try {
            uebaModelService.detect(logEntity);
        } catch (Exception ignored) {
        }
    }

    /** 分片批量落库；aggregated=true 时走「重复次数累加」语句 */
    private void persistChunks(List<AuditLog> entities, boolean aggregated) {
        for (int from = 0; from < entities.size(); from += batchSize) {
            List<AuditLog> chunk = entities.subList(from, Math.min(from + batchSize, entities.size()));
            // 批量路径不走 MyBatis 填充插件（参数是 Map），这里显式补齐主键/时间/逻辑删除位
            long[] ids = IdGen.nextIds(chunk.size());
            LocalDateTime now = LocalDateTime.now();
            for (int i = 0; i < chunk.size(); i++) {
                AuditLog e = chunk.get(i);
                if (e.getId() == null) {
                    e.setId(ids[i]);
                }
                if (e.getCreateTime() == null) {
                    e.setCreateTime(now);
                }
                if (e.getDeleted() == null) {
                    e.setDeleted(0);
                }
            }
            long t0 = System.currentTimeMillis();
            if (aggregated) {
                auditLogMapper.insertBatchAggregated(chunk);
            } else {
                auditLogMapper.insertBatch(chunk);
            }
            // OPT-K3/K4：落库行数与耗时埋点，供复测区分「消费慢」与「写库慢」
            metrics.add(aggregated ? "logs.mysql.aggregated" : "logs.mysql.inserted", chunk.size());
            metrics.add("logs.mysql.persist_ms", System.currentTimeMillis() - t0);
        }
    }

    /** 尽力而为的基线检测，任何异常都不影响入库主流程 */
    private void detectBaseline(AuditLog logEntity) {
        try {
            behaviorBaselineService.detectAsync(logEntity);
        } catch (Exception ignored) {
        }
        try {
            uebaModelService.detectAsync(logEntity);
        } catch (Exception ignored) {
        }
    }

    /**
     * 解析补全：上游仅带原始报文（如 Syslog UDP/RingBuffer 通道未走规范化引擎）时，
     * 落库前统一补跑多级解析责任链，产出 parseStatus/parserName/维度字典等丰富字段。
     * 上游已带 parseStatus 的记录（HTTP/Agent/结构化通道）不做二次解析。
     */
    @SuppressWarnings("unchecked")
    private void enrichIfUnparsed(Map<String, Object> record) {
        if (record.get("parseStatus") != null) {
            return;
        }
        String raw = str(record.get("rawMessage"));
        if (raw == null || raw.isBlank()) {
            raw = str(record.get("message"));
        }
        if (raw == null || raw.isBlank()) {
            return;
        }
        try {
            com.audit.collector.model.NormalizedLogEvent ev =
                    com.audit.collector.core.LogNormalizer.normalize(raw, null, str(record.get("sourceIp")));
            if (ev == null) {
                return;
            }
            putIfAbsent(record, "parseStatus", ev.getParseStatus());
            putIfAbsent(record, "parserName", ev.getParserName());
            putIfAbsent(record, "watermark", ev.getWatermark());
            putIfAbsent(record, "vendor", ev.getVendor());
            putIfAbsent(record, "product", ev.getProduct());
            putIfAbsent(record, "eventName", ev.getEventName());
            putIfAbsent(record, "eventCategory", ev.getEventCategory());
            putIfAbsent(record, "userName", ev.getUserName());
            putIfAbsent(record, "threatLevel", ev.getThreatLevel());
            putIfAbsent(record, "riskScore", ev.getRiskScore());
            putIfAbsent(record, "destIp", ev.getDestIp());
            putIfAbsent(record, "sourcePort", ev.getSourcePort());
            putIfAbsent(record, "destPort", ev.getDestPort());
            putIfAbsent(record, "protocol", ev.getProtocol());
            // 设备解析器能给出比"来源IP兜底"更准确的主机名/设备时间：定向覆盖
            Object upstreamHost = record.get("hostName");
            if (ev.getHostName() != null && (upstreamHost == null
                    || String.valueOf(upstreamHost).isBlank()
                    || String.valueOf(upstreamHost).equals(str(record.get("sourceIp")))
                    || "huawei-vrp".equals(ev.getParserName()))) {
                record.put("hostName", ev.getHostName());
            }
            if ("huawei-vrp".equals(ev.getParserName()) && "PARSED".equals(ev.getParseStatus())
                    && ev.getLogTime() != null) {
                record.put("logTime", ev.getLogTime()
                        .atZone(java.time.ZoneId.systemDefault()).toInstant().toEpochMilli());
            }
            // 日志类型定向覆盖：syslog 通道上游统一填 "syslog"，若解析器识别出更具体的
            // 业务类型（web/snmp_trap/database 等）则覆盖，未识别时保留通道类型
            Object upstreamLogType = record.get("logType");
            if (ev.getLogType() != null && !ev.getLogType().isBlank()
                    && (upstreamLogType == null || String.valueOf(upstreamLogType).isBlank()
                    || "syslog".equals(upstreamLogType))) {
                record.put("logType", ev.getLogType());
            }
            if (ev.getDimensions() != null && !ev.getDimensions().isEmpty()) {
                record.putIfAbsent("dimensions", ev.getDimensions());
            }
            if (record.get("logTime") == null && ev.getLogTime() != null) {
                record.put("logTime", ev.getLogTime()
                        .atZone(java.time.ZoneId.systemDefault()).toInstant().toEpochMilli());
            }
            // Syslog 旁路（RingBuffer->Kafka->本层）没有经过 IngestPipeline 的聚合判定，
            // 且 record 无 eventId（toEntity 每次随机生成 UUID，导致每行都是独立日志）。
            // 在此补跑聚合：命中窗口则复用 leader eventId 并标记聚合项，
            // 由落库层 insertBatchAggregated 累加 repeat_count / 推进 last_time。
            if (record.get("eventId") == null) {
                try {
                    com.audit.normalizer.aggregate.LogAggregator.Outcome outcome = logAggregator.classify(ev);
                    record.put("eventId", outcome.eventId());
                    if (outcome.duplicate()) {
                        record.put("aggregateDuplicate", true);
                    }
                    record.putIfAbsent("repeatCount", 1);
                } catch (Exception aggEx) {
                    log.debug("重复聚合判定失败: {}", aggEx.getMessage());
                }
            }
        } catch (Exception e) {
            // 解析补全是尽力而为：失败时保留原始字段落库
            log.debug("日志解析补全失败: {}", e.getMessage());
        }
    }

    private static void putIfAbsent(Map<String, Object> record, String key, Object value) {
        if (value != null && record.get(key) == null) {
            record.put(key, value);
        }
    }

    /** 规范化记录 -> 实体（单条/批量共用，保证两条链路字段口径一致） */
    private AuditLog toEntity(Map<String, Object> record) {
        AuditLog logEntity = new AuditLog();
        logEntity.setEventId(cut(str(record.get("eventId")), L_EVENT_ID));
        logEntity.setLogType(cut(str(record.get("logType")), L_LOG_TYPE));
        logEntity.setVendor(cut(str(record.get("vendor")), L_VENDOR));
        logEntity.setProduct(cut(str(record.get("product")), L_PRODUCT));
        logEntity.setEventName(cut(str(record.get("eventName")), L_EVENT_NAME));
        logEntity.setEventCategory(cut(str(record.get("eventCategory")), L_EVENT_CATEGORY));
        logEntity.setSourceIp(cut(str(record.get("sourceIp")), L_IP));
        logEntity.setDestIp(cut(str(record.get("destIp")), L_IP));
        logEntity.setSourcePort(num(record.get("sourcePort")));
        logEntity.setDestPort(num(record.get("destPort")));
        logEntity.setProtocol(cut(str(record.get("protocol")), L_PROTOCOL));
        logEntity.setUserName(cut(str(record.get("userName")), L_USER));
        logEntity.setHostName(cut(str(record.get("hostName")), L_HOST));
        logEntity.setThreatLevel(clamp(num(record.get("threatLevel")), 1, 5));
        logEntity.setRiskScore(clamp(num(record.get("riskScore")), 0, 100));
        Object message = record.get("message") != null ? record.get("message") : record.get("rawMessage");
        logEntity.setRawMessage(cut(str(message), L_RAW));
        logEntity.setGeoCountry(cut(str(record.get("geoCountry")), L_GEO));
        logEntity.setGeoCity(cut(str(record.get("geoCity")), L_GEO));
        logEntity.setParseStatus(cut(str(record.get("parseStatus")), L_PARSE_STATUS));
        logEntity.setParserName(cut(str(record.get("parserName")), L_PARSER_NAME));
        logEntity.setWatermark(cut(str(record.get("watermark")), L_WATERMARK));
        // 重复聚合：首条 repeatCount=1，重复项由 SQL upsert 累加；last_time 记录最近出现时间
        Integer repeat = num(record.get("repeatCount"));
        logEntity.setRepeatCount(repeat == null || repeat < 1 ? 1 : repeat);
        Object aggregateFlag = record.get("aggregateDuplicate");
        logEntity.setAggregateDuplicate(aggregateFlag != null && Boolean.parseBoolean(String.valueOf(aggregateFlag)));
        LocalDateTime last = eventTimeOrNull(record.get("lastTime"));
        logEntity.setExtraJson(dimensionsJson(record.get("dimensions")));
        // 分级分权：归属节点由采集记录显式携带（数据源配置节点后自动贯通），
        // 未携带时留空，查询层按"未归属"语义处理
        logEntity.setNodeCode(cut(str(record.get("nodeCode")), 64));
        // 使用采集侧解析出的日志时间，而不是落库时间，避免补采/积压时时间轴失真
        logEntity.setLogTime(eventTime(record.get("logTime")));
        logEntity.setLastTime(last == null ? logEntity.getLogTime() : last);
        if (logEntity.getEventId() == null) {
            logEntity.setEventId(java.util.UUID.randomUUID().toString().replace("-", ""));
        }
        return logEntity;
    }

    @Override
    public PageResult<AuditLog> search(Map<String, Object> query, long page, long size) {
        AuditLogQuery q = toQuery(query, page, size);
        // 按配置委托给版本A(MySQL) / 版本B(ES) 引擎，数据范围过滤由引擎内保证
        return searchEngine.search(q, page, size);
    }

    @Override
    public Map<String, Object> aggregate(Map<String, Object> query, String field, int size) {
        // 与检索共用同一条件解析（含数据范围 scope），聚合口径与检索结果一致
        AuditLogQuery q = toQuery(query, 1, 1);
        String f = com.audit.search.LogAggregateSupport.normalizeField(field);
        int n = com.audit.search.LogAggregateSupport.normalizeSize(size);
        return searchEngine.aggregate(q, f, n);
    }

    /** 统一的检索条件解析：查询参数 -> AuditLogQuery（scope 强制由当前登录用户数据范围决定） */
    @Override
    public AuditLogQuery toQuery(Map<String, Object> query, long page, long size) {
        AuditLogQuery q = new AuditLogQuery();
        // 分级分权数据面：按当前登录用户的数据范围做行级过滤（ALL 不过滤，SELF 仅看与己相关）
        q.scope = dataScopeHelper.current();
        String keyword = str(query.get("keyword"));
        if (keyword != null && !keyword.isBlank()) {
            q.keyword = keyword.length() > 128 ? keyword.substring(0, 128) : keyword;
        }
        // 时间范围过滤：前端日期选择器传 startTime/endTime（yyyy-MM-dd HH:mm:ss 或 yyyy-MM-dd）
        q.startTime = parseTime(str(query.get("startTime")), false);
        q.endTime = parseTime(str(query.get("endTime")), true);
        // 前端会把未填写的筛选项以空字符串提交，必须按“未提供”处理，否则会拼出 = '' 导致查不到数据
        q.logType = nz(query.get("logType"));
        q.sourceIp = nz(query.get("sourceIp"));
        q.destIp = nz(query.get("destIp"));
        q.userName = nz(query.get("userName"));
        q.threatLevel = blank(query.get("threatLevel")) ? null : num(query.get("threatLevel"));
        q.eventCategory = nz(query.get("eventCategory"));
        q.offset = Math.max(0, (page - 1) * size);
        q.limit = size;
        return q;
    }

    @Override
    public AuditLog getById(Long id) {
        if (id == null) return null;
        // 分级分权：单条详情同样过范围校验，防止按 id 枚举越权读原文
        AuditLogQuery q = new AuditLogQuery();
        q.id = id;
        q.scope = dataScopeHelper.current();
        return auditLogMapper.searchByIdScoped(q);
    }

    /** 采集侧 logTime：毫秒时间戳或常见字符串格式；缺失/非法时回退当前时间 */
    private static LocalDateTime eventTime(Object value) {
        LocalDateTime parsed = eventTimeOrNull(value);
        return parsed == null ? LocalDateTime.now() : parsed;
    }

    /** 与 eventTime 相同的解析规则，但缺失/非法时返回 null（lastTime 允许为空） */
    private static LocalDateTime eventTimeOrNull(Object value) {
        if (value == null) {
            return null;
        }
        try {
            if (value instanceof Number n) {
                return LocalDateTime.ofInstant(java.time.Instant.ofEpochMilli(n.longValue()),
                        java.time.ZoneId.systemDefault());
            }
            String v = String.valueOf(value).trim();
            if (v.isEmpty()) {
                return null;
            }
            if (v.matches("\\d{13}")) {
                return LocalDateTime.ofInstant(java.time.Instant.ofEpochMilli(Long.parseLong(v)),
                        java.time.ZoneId.systemDefault());
            }
            if (v.length() == 10) {
                return LocalDate.parse(v).atStartOfDay();
            }
            // 兼容 2026-11-21T10:00:00 / 带毫秒 / 带空格 三种常见形态（ISO_LOCAL_DATE_TIME 只认 T）
            String iso = v.indexOf(' ') > 0 ? v.replace(' ', 'T') : v;
            return LocalDateTime.parse(iso, DateTimeFormatter.ISO_LOCAL_DATE_TIME);
        } catch (Exception e) {
            return null;
        }
    }

    /** 解析 yyyy-MM-dd / yyyy-MM-dd HH:mm:ss；日期型 endTime 取当天 23:59:59 */
    private static LocalDateTime parseTime(String value, boolean endOfDay) {
        if (value == null || value.isBlank()) {
            return null;
        }
        try {
            String v = value.trim().replace('T', ' ');
            if (v.length() == 10) {
                LocalDate d = LocalDate.parse(v);
                return endOfDay ? d.atTime(23, 59, 59) : d.atStartOfDay();
            }
            return LocalDateTime.parse(v, DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss"));
        } catch (Exception e) {
            return null;
        }
    }

    /** 规范维度序列化到 extra_json，供检索与取证回溯 */
    private static String dimensionsJson(Object dimensions) {
        if (dimensions == null) {
            return null;
        }
        try {
            String json = JSON.writeValueAsString(dimensions);
            return cut(json, L_EXTRA);
        } catch (Exception e) {
            log.debug("维度序列化失败: {}", e.getMessage());
            return null;
        }
    }

    private static String str(Object o) { return o == null ? null : String.valueOf(o); }

    /** 空串/纯空白按未提供处理 */
    private static String nz(Object o) {
        if (o == null) return null;
        String s = String.valueOf(o).trim();
        return s.isEmpty() ? null : s;
    }

    private static boolean blank(Object o) {
        return o == null || String.valueOf(o).isBlank();
    }

    private static String cut(String s, int max) {
        return s == null || s.length() <= max ? s : s.substring(0, max);
    }

    private static Integer clamp(Integer v, int min, int max) {
        if (v == null) {
            return null;
        }
        return Math.max(min, Math.min(max, v));
    }

    private static Integer num(Object o) {
        if (o == null) return null;
        try { return Integer.valueOf(String.valueOf(o)); } catch (Exception e) { return null; }
    }
}
