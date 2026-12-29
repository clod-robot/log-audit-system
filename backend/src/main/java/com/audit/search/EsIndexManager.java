package com.audit.search;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.annotation.PostConstruct;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.elasticsearch.client.Request;
import org.elasticsearch.client.Response;
import org.elasticsearch.client.ResponseException;
import org.elasticsearch.client.RestClient;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.time.temporal.IsoFields;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 版本B：ES 索引生命周期管理（别名 + 物理索引 + 可配置分词器）。
 *
 * <p><b>索引架构</b>：对外只暴露一个稳定的<b>别名</b>（{@code audit.search.es-index}），
 * 检索与写入都走别名；真实数据落在按分词器与时间命名的物理索引上
 * （{@code {alias}-{analyzer}-{yyyyMMddHHmmssSSS}}）。换分词器时新建物理索引、
 * 全量回灌后<b>原子切换别名</b>，不需要停服务，旧索引切换成功后再删除。</p>
 *
 * <p><b>可配置分词器</b>：中文文本字段统一引用一个分析器（ngram 模式为自定义
 * {@code audit_text}；IK 模式直接引用内置的 {@code ik_smart}/{@code ik_max_word}）。
 * keyword/date/数值等结构化字段与数据范围字段在所有模式下映射完全一致，
 * 保证切换分词器不会改变权限过滤与精确检索语义。</p>
 *
 * <p><b>旧版兼容</b>：升级前若已存在与别名同名的具体索引（无别名架构），启动时不强删，
 * 检索/写入继续可用；管理员执行一次“重建并切换”后自动迁移到别名架构。ES 不允许别名与
 * 具体索引同名，因此迁移切换瞬间会先删旧具体索引再加别名（毫秒级窗口，仅一次）。</p>
 */
@Slf4j
@Component
@ConditionalOnProperty(name = "audit.search.engine", havingValue = "elasticsearch")
@RequiredArgsConstructor
public class EsIndexManager {

    private static final DateTimeFormatter TS = DateTimeFormatter.ofPattern("yyyyMMddHHmmssSSS");
    private static final long IK_PROBE_TTL_MS = 10_000L;

    private final RestClient restClient;
    private final SearchProperties props;

    private final ObjectMapper json = new ObjectMapper();

    /** IK 插件探测缓存，避免状态轮询频繁访问 ES 集群 */
    private volatile long ikProbeAt = 0L;
    private volatile boolean ikProbeResult = false;

    @PostConstruct
    public void init() {
        try {
            ensureReady();
        } catch (Exception e) {
            log.warn("[ES] 索引初始化失败（ES 可能暂不可达），检索暂不可用但系统继续启动；"
                    + "ES 恢复后可在「检索引擎」页执行重建: {}", e.getMessage());
        }
    }

    /** 启动初始化：确保 ILM 就绪、按周索引与读写别名就绪；旧版无别名布局保持原样，待重建迁移 */
    public void ensureReady() throws IOException {
        if (props.isEsIlmEnabled()) {
            ensureIlmPolicy();
        }
        String alias = alias();
        // 旧版同名具体索引（无别名架构）：保持单索引读写，不自动迁移，避免删除数据；
        // 但补建写别名指向它，保证写入器统一走写别名不会失败
        if (indexExists(alias) && !aliasExists(alias)) {
            String writeAlias = props.getEsWriteAlias();
            if (!aliasExists(writeAlias)) {
                addAlias(writeAlias, alias);
            }
            log.warn("[ES] 检测到旧版具体索引 {}（未使用别名架构）。检索/写入继续走单索引（写别名 {} 已指向它）；"
                    + "执行一次重建可迁移到按周别名架构并启用滚动与 ILM", alias, writeAlias);
            return;
        }
        rolloverIfNeeded();
        log.info("[ES] 索引就绪：读别名 {} -> [{}]，写别名 {} -> {}，配置分词器 {}",
                alias, String.join(", ", listIndices(alias)), props.getEsWriteAlias(),
                currentAliasTarget(props.getEsWriteAlias()), configuredAnalyzer().code());
    }

    /** 当前 ISO 周键，如 2026w52（按自然周滚动，删除粒度 ≤7 天） */
    static String currentWeekKey() {
        LocalDate d = LocalDate.now();
        return String.format("%04dw%02d", d.get(IsoFields.WEEK_BASED_YEAR),
                d.get(IsoFields.WEEK_OF_WEEK_BASED_YEAR));
    }

    /** 按周物理索引命名：{alias}-{analyzer}-{yyyy}W{ww}-{HHmmss}（含 analyzer 便于反推与排障） */
    static String newWeeklyIndexName(String alias, EsAnalyzer analyzer, String week) {
        return alias + "-" + analyzer.code() + "-" + week + "-"
                + LocalDateTime.now().format(DateTimeFormatter.ofPattern("HHmmss"));
    }

    /** 创建/更新 ILM 策略（幂等）：hot 立即活跃，索引创建 retentionDays 天后 delete。单节点不做跨介质 allocate */
    public void ensureIlmPolicy() throws IOException {
        String policy = props.getEsIlmPolicy();
        int days = Math.max(180, props.getEsRetentionDays());
        String body = """
                {
                  "policy": {
                    "phases": {
                      "hot": { "min_age": "0ms", "actions": { "set_priority": { "priority": 100 } } },
                      "delete": { "min_age": "%dd", "actions": { "delete": {} } }
                    }
                  }
                }
                """.formatted(days);
        Request req = new Request("PUT", "/_ilm/policy/" + policy);
        req.setJsonEntity(body);
        restClient.performRequest(req);
        log.info("[ES] ILM 策略 {} 就绪（索引创建 {} 天后删除，法定基线 180 天）", policy, days);
    }

    /**
     * 按周滚动：当前写索引不是本周（或不存在的首次启动）时创建新周索引，
     * 读别名加入新索引、写别名原子切换到新索引；旧周索引保留在读别名里供历史检索，由 ILM 清理。
     * 由启动与定时服务重复调用，天然幂等。
     */
    public synchronized String rolloverIfNeeded() throws IOException {
        String alias = alias();
        String writeAlias = props.getEsWriteAlias();
        String week = currentWeekKey();
        String currentWrite = currentAliasTarget(writeAlias);
        EsAnalyzer configured = configuredAnalyzer();
        if (currentWrite != null && currentWrite.contains(week)) {
            // 同一周：仅当当前写索引分词器已等于目标分词器时无需滚动；
            // 切换分词器后检测不一致，立即滚动一个新索引（历史索引保留在读别名，不受影响）
            EsAnalyzer active = detectAnalyzer(currentWrite);
            if (active == configured) {
                ensureReadAliasContains(alias, currentWrite);
                return currentWrite;
            }
            log.info("[ES] 检测到分词器变更 {} -> {}，滚动新索引使新数据生效（历史索引不变）",
                    active == null ? "?" : active.code(), configured.code());
        }
        if (configured.requiresIkPlugin() && !ikInstalled()) {
            log.warn("[ES] 分词器 {} 需要 analysis-ik 插件但当前未安装，本次滚动跳过，继续写旧索引", configured.code());
            return currentWrite;
        }
        String physical = newWeeklyIndexName(alias, configured, week);
        createPhysicalIndex(physical, configured, false);

        List<Map<String, Object>> actions = new ArrayList<>();
        actions.add(Map.of("add", Map.of("index", physical, "alias", alias))); // 读别名覆盖新索引
        if (currentWrite != null) {
            actions.add(Map.of("remove", Map.of("index", currentWrite, "alias", writeAlias)));
        }
        Map<String, Object> addWrite = new LinkedHashMap<>();
        addWrite.put("index", physical);
        addWrite.put("alias", writeAlias);
        addWrite.put("is_write_index", true);
        actions.add(Map.of("add", addWrite));
        Request req = new Request("POST", "/_aliases");
        req.setJsonEntity(json.writeValueAsString(Map.of("actions", actions)));
        restClient.performRequest(req);
        log.info("[ES] 按周滚动完成：周期 {}，新索引 {}（分词器 {}，分片 {}，副本 {}），读/写别名已更新",
                week, physical, configured.code(), props.getEsShards(), props.getEsReplicas());
        return physical;
    }

    /** 确保读别名包含指定索引（幂等；已含时跳过） */
    private void ensureReadAliasContains(String alias, String index) throws IOException {
        if (!listIndices(alias).contains(index)) {
            Request req = new Request("POST", "/_aliases");
            req.setJsonEntity(json.writeValueAsString(Map.of("actions",
                    List.of(Map.of("add", Map.of("index", index, "alias", alias))))));
            restClient.performRequest(req);
        }
    }

    /** 读别名（或具体索引）下的全部物理索引名 */
    public List<String> listIndices(String aliasOrIndex) {
        try {
            Response resp = restClient.performRequest(new Request("GET", "/_alias/" + aliasOrIndex));
            Map<String, Object> m = readMap(resp);
            return (m == null || m.containsKey("error")) ? List.of() : new ArrayList<>(m.keySet());
        } catch (Exception e) {
            log.debug("[ES] 列出索引 {} 失败: {}", aliasOrIndex, e.getMessage());
            return List.of();
        }
    }

    /**
     * 字段治理：统计读别名下当前 mapping 的字段总数（_field_caps?fields=* 的 fields 键数），
     * 与 index.mapping.total_fields.limit 对比，用于防字段爆炸（≥80% 由调用方告警）。
     * 查询失败时 fieldCount 为 -1（状态接口其余字段不受影响）。
     */
    public Map<String, Object> fieldStats() {
        int limit = props.getEsTotalFieldsLimit() > 0 ? props.getEsTotalFieldsLimit() : DEFAULT_TOTAL_FIELDS_LIMIT;
        int count = -1;
        try {
            Request req = new Request("GET", "/" + alias() + "/_field_caps?fields=*");
            Map<String, Object> body = readMap(restClient.performRequest(req));
            Object fields = body == null ? null : body.get("fields");
            if (fields instanceof Map<?, ?> fm) {
                count = fm.size();
            }
        } catch (Exception e) {
            log.debug("[ES] 字段数统计失败: {}", e.getMessage());
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("fieldCount", count);
        m.put("fieldLimit", limit);
        m.put("fieldUsagePct", count < 0 ? null : Math.min(100, count * 100 / limit));
        m.put("fieldWarning", count >= 0 && count * 100 / limit >= 80);
        return m;
    }

    public String alias() {
        return props.getEsIndex();
    }

    /**
     * 切换目标分词器：只影响新索引（更新运行期配置，触发一次滚动让新索引用新分词器）；
     * 历史索引保留原分词器、仍可检索，全程不重建、不停服务。
     */
    public synchronized String switchAnalyzer(String analyzerRaw) throws IOException {
        EsAnalyzer target = EsAnalyzer.parse(analyzerRaw);
        if (target.requiresIkPlugin() && !ikInstalled()) {
            throw new IllegalStateException("分词器 " + target.code()
                    + " 需要 ES 安装 analysis-ik 插件（版本须与 ES 一致），当前未检测到该插件");
        }
        props.setEsAnalyzer(target.code());
        String physical = rolloverIfNeeded();
        log.info("[ES] 分词器已切换为 {}（仅影响新索引 {}，历史索引保持不变）", target.code(), physical);
        return physical;
    }

    /** 配置的分词器（非法值记录告警并回退 ngram，保证启动不中断） */
    public EsAnalyzer configuredAnalyzer() {
        try {
            return EsAnalyzer.parse(props.getEsAnalyzer());
        } catch (IllegalArgumentException e) {
            log.warn("[ES] 配置的分词器 '{}' 非法，回退 ngram", props.getEsAnalyzer());
            return EsAnalyzer.NGRAM;
        }
    }

    /** 当前实际生效的分词器：写别名指向的当前索引 > 读别名目标 > 旧版索引（ngram）> 配置值 */
    public EsAnalyzer effectiveAnalyzer() {
        String write = currentAliasTarget(props.getEsWriteAlias());
        if (write != null) {
            EsAnalyzer active = detectAnalyzer(write);
            if (active != null) {
                return active;
            }
        }
        String alias = alias();
        String target = currentAliasTarget(alias);
        if (target != null) {
            EsAnalyzer active = detectAnalyzer(target);
            if (active != null) {
                return active;
            }
        } else if (indexExists(alias)) {
            // 旧版无别名布局只可能是内置 ngram 创建的
            return EsAnalyzer.NGRAM;
        }
        return configuredAnalyzer();
    }

    /**
     * 生成索引 settings + mappings 模板。
     * 除中文文本分析器引用外，所有字段定义在 ngram/ik_smart/ik_max_word 三种模式下保持一致。
     *
     * @param analyzer  目标分词器
     * @param bulkBuild 大批量灌入期间关闭自动刷新（refresh_interval=-1），完成后再恢复并 refresh
     */
    /** 默认字段数上限（防字段爆炸）/ 默认 ES 侧慢查询日志阈值 */
    static final int DEFAULT_TOTAL_FIELDS_LIMIT = 200;
    static final String DEFAULT_SLOWLOG_QUERY_WARN = "2s";
    /** OPT-E1：写索引侧默认值（与 SearchProperties 默认一致） */
    static final String DEFAULT_REFRESH_INTERVAL = "10s";
    static final String DEFAULT_TRANSLOG_DURABILITY = "async";
    static final String DEFAULT_TRANSLOG_SYNC_INTERVAL = "5s";
    static final int DEFAULT_MERGE_MAX_THREADS = 1;

    static String buildIndexTemplate(EsAnalyzer analyzer, boolean bulkBuild) {
        return buildIndexTemplate(analyzer, bulkBuild, 1, 0, null);
    }

    /**
     * 带分片/副本/ILM 的索引模板（字段上限与 slowlog 取默认值）。
     *
     * @param shards    主分片数（单节点保守默认 3）
     * @param replicas  副本数（单节点默认 0）
     * @param ilmPolicy ILM 策略名，非 null 时写入 index.lifecycle.name 绑定；null 表示不绑定
     */
    static String buildIndexTemplate(EsAnalyzer analyzer, boolean bulkBuild,
                                     int shards, int replicas, String ilmPolicy) {
        return buildIndexTemplate(analyzer, bulkBuild, shards, replicas, ilmPolicy,
                DEFAULT_TOTAL_FIELDS_LIMIT, DEFAULT_SLOWLOG_QUERY_WARN);
    }

    /**
     * R1：增加字段数上限（index.mapping.total_fields.limit）与 ES 侧 slowlog 阈值。
     * 这些 settings 只对新建周索引生效，存量索引不受影响。
     */
    static String buildIndexTemplate(EsAnalyzer analyzer, boolean bulkBuild,
                                     int shards, int replicas, String ilmPolicy,
                                     int totalFieldsLimit, String slowlogQueryWarn) {
        return buildIndexTemplate(analyzer, bulkBuild, shards, replicas, ilmPolicy, totalFieldsLimit,
                slowlogQueryWarn, DEFAULT_REFRESH_INTERVAL, DEFAULT_TRANSLOG_DURABILITY,
                DEFAULT_TRANSLOG_SYNC_INTERVAL, DEFAULT_MERGE_MAX_THREADS);
    }

    /**
     * OPT-E1：写索引侧可调参数（refresh / translog / merge 线程）。
     * 这些 settings 只影响新建索引；旧索引需重建或手工改 settings。
     *
     * @param refreshInterval   刷新间隔（"-1" 关闭）；bulkBuild=true 时强制 "-1"
     * @param translogDurability request / async
     * @param translogSyncInterval async 模式 fsync 周期
     * @param mergeMaxThreads    单索引后台 merge 线程数
     */
    static String buildIndexTemplate(EsAnalyzer analyzer, boolean bulkBuild,
                                     int shards, int replicas, String ilmPolicy,
                                     int totalFieldsLimit, String slowlogQueryWarn,
                                     String refreshInterval, String translogDurability,
                                     String translogSyncInterval, int mergeMaxThreads) {
        EsAnalyzer a = analyzer == null ? EsAnalyzer.NGRAM : analyzer;
        String analyzerRef;
        String ngramSetting;
        String analysisBlock;
        if (a == EsAnalyzer.NGRAM) {
            analyzerRef = EsAnalyzer.NGRAM_ANALYZER_NAME;
            ngramSetting = ",\n        \"index.max_ngram_diff\": 2";
            analysisBlock = """
                    ,
                    "analysis": {
                      "analyzer": {
                        "%s": {
                          "type": "custom",
                          "tokenizer": "%s",
                          "filter": ["lowercase"]
                        }
                      },
                      "tokenizer": {
                        "%s": {
                          "type": "ngram",
                          "min_gram": 1,
                          "max_gram": 2,
                          "token_chars": ["letter", "digit"]
                        }
                      }
                    }""".formatted(EsAnalyzer.NGRAM_ANALYZER_NAME,
                    EsAnalyzer.NGRAM_TOKENIZER_NAME, EsAnalyzer.NGRAM_TOKENIZER_NAME);
        } else {
            // IK 插件注册了 ik_smart / ik_max_word 分析器类型，可直接在 mapping 中引用
            analyzerRef = a.code();
            ngramSetting = "";
            analysisBlock = "";
        }
        int safeShards = shards > 0 ? shards : 1;
        int safeReplicas = Math.max(0, replicas);
        int safeFieldsLimit = totalFieldsLimit > 0 ? totalFieldsLimit : DEFAULT_TOTAL_FIELDS_LIMIT;
        String safeSlowlog = normalizeSlowlog(slowlogQueryWarn);
        String safeRefresh = bulkBuild ? "-1" : normalizeRefresh(refreshInterval);
        String safeDurability = normalizeDurability(translogDurability);
        String safeSync = normalizeSyncInterval(translogSyncInterval);
        int safeMerge = mergeMaxThreads > 0 ? mergeMaxThreads : DEFAULT_MERGE_MAX_THREADS;
        // OPT-E1：translog async 才需要 sync_interval；request 模式每次 bulk 都 fsync
        String translogSyncSetting = "async".equals(safeDurability)
                ? ",\n        \"index.translog.sync_interval\": \"" + safeSync + "\"" : "";
        String ilmSetting = (ilmPolicy == null || ilmPolicy.isBlank()) ? ""
                : ",\n        \"index.lifecycle.name\": \"" + ilmPolicy + "\"";
        return """
                {
                  "settings": {
                    "number_of_shards": %d,
                    "number_of_replicas": %d,
                    "refresh_interval": "%s",
                    "index.translog.durability": "%s"%s,
                    "index.merge.scheduler.max_thread_count": %d%s%s%s,
                    "index.mapping.total_fields.limit": %d,
                    "index.search.slowlog.threshold.query.warn": "%s",
                    "index.search.slowlog.threshold.fetch.warn": "1s",
                    "index.indexing.slowlog.threshold.index.warn": "5s"
                  },
                  "mappings": {
                    "properties": {
                      "id": {"type": "long"},
                      "eventId": {"type": "keyword"},
                      "logTime": {"type": "date", "format": "yyyy-MM-dd HH:mm:ss||epoch_millis"},
                      "logType": {"type": "keyword"},
                      "vendor": {"type": "keyword"},
                      "product": {"type": "keyword"},
                      "eventName": {"type": "keyword", "fields": {"text": {"type": "text", "analyzer": "%s"}}},
                      "eventCategory": {"type": "keyword"},
                      "sourceIp": {"type": "keyword"},
                      "destIp": {"type": "keyword"},
                      "sourcePort": {"type": "integer"},
                      "destPort": {"type": "integer"},
                      "protocol": {"type": "keyword"},
                      "userName": {"type": "keyword"},
                      "hostName": {"type": "keyword"},
                      "threatLevel": {"type": "integer"},
                      "riskScore": {"type": "integer"},
                      "rawMessage": {"type": "text", "analyzer": "%s"},
                      "ruleId": {"type": "long"},
                      "ruleName": {"type": "keyword"},
                      "geoCountry": {"type": "keyword"},
                      "geoCity": {"type": "keyword"},
                      "extraJson": {"type": "text", "analyzer": "%s"},
                      "parseStatus": {"type": "keyword"},
                      "parserName": {"type": "keyword"},
                      "watermark": {"type": "keyword"},
                      "repeatCount": {"type": "integer"},
                      "lastTime": {"type": "date", "format": "yyyy-MM-dd HH:mm:ss||epoch_millis"},
                      "nodeCode": {"type": "keyword"},
                      "createTime": {"type": "date", "format": "yyyy-MM-dd HH:mm:ss||epoch_millis"},
                      "deleted": {"type": "integer"}
                    }
                  }
                }
                """.formatted(safeShards, safeReplicas, safeRefresh, safeDurability, translogSyncSetting,
                safeMerge, ngramSetting, analysisBlock, ilmSetting,
                safeFieldsLimit, safeSlowlog, analyzerRef, analyzerRef, analyzerRef);
    }

    /** refresh_interval 仅允许 "-1" 或 数字+ms/s/m；非法回退默认 */
    static String normalizeRefresh(String raw) {
        if (raw == null) {
            return DEFAULT_REFRESH_INTERVAL;
        }
        String v = raw.trim().toLowerCase();
        if (v.matches("-1|\\d{1,5}(ms|s|m)")) {
            return "-1".equals(v) ? "-1" : v;
        }
        log.warn("[ES] refresh-interval 配置 '{}' 非法，回退默认 {}", raw, DEFAULT_REFRESH_INTERVAL);
        return DEFAULT_REFRESH_INTERVAL;
    }

    static String normalizeDurability(String raw) {
        if (raw == null) {
            return DEFAULT_TRANSLOG_DURABILITY;
        }
        String v = raw.trim().toLowerCase();
        if ("request".equals(v) || "async".equals(v)) {
            return v;
        }
        log.warn("[ES] translog-durability 配置 '{}' 非法，回退默认 {}", raw, DEFAULT_TRANSLOG_DURABILITY);
        return DEFAULT_TRANSLOG_DURABILITY;
    }

    static String normalizeSyncInterval(String raw) {
        if (raw == null) {
            return DEFAULT_TRANSLOG_SYNC_INTERVAL;
        }
        String v = raw.trim().toLowerCase();
        if (v.matches("\\d{1,5}(ms|s)")) {
            return v;
        }
        log.warn("[ES] translog-sync-interval 配置 '{}' 非法，回退默认 {}", raw, DEFAULT_TRANSLOG_SYNC_INTERVAL);
        return DEFAULT_TRANSLOG_SYNC_INTERVAL;
    }

    /** slowlog 阈值只允许“数字+时间单位”（如 2s / 500ms / 1m），防配置注入破坏模板 JSON；非法回退默认 */
    static String normalizeSlowlog(String raw) {
        if (raw == null) {
            return DEFAULT_SLOWLOG_QUERY_WARN;
        }
        String v = raw.trim();
        if (!v.matches("\\d{1,6}(ms|s|m|h|d)")) {
            log.warn("[ES] slowlog 阈值配置 '{}' 非法，回退默认 {}", raw, DEFAULT_SLOWLOG_QUERY_WARN);
            return DEFAULT_SLOWLOG_QUERY_WARN;
        }
        return v;
    }

    /** 物理索引命名：{alias}-{analyzer}-{时间戳}，可读且不与历史索引冲突 */
    static String newPhysicalIndexName(String alias, EsAnalyzer analyzer) {
        return alias + "-" + analyzer.code() + "-" + LocalDateTime.now().format(TS);
    }

    /** 创建物理索引（幂等：已存在忽略） */
    public void createPhysicalIndex(String physical, EsAnalyzer analyzer, boolean bulkBuild) throws IOException {
        if (analyzer.requiresIkPlugin() && !ikInstalled()) {
            throw new IllegalStateException("分词器 " + analyzer.code()
                    + " 需要 ES 安装 analysis-ik 插件（版本须与 ES 一致），当前未检测到该插件");
        }
        Request req = new Request("PUT", "/" + physical);
        String ilm = props.isEsIlmEnabled() ? props.getEsIlmPolicy() : null;
        req.setJsonEntity(buildIndexTemplate(analyzer, bulkBuild,
                props.getEsShards(), props.getEsReplicas(), ilm,
                props.getEsTotalFieldsLimit(), props.getEsSlowlogQueryWarn(),
                props.getEsRefreshInterval(), props.getEsTranslogDurability(),
                props.getEsTranslogSyncInterval(), props.getEsMergeMaxThreads()));
        try {
            restClient.performRequest(req);
            log.info("[ES] 物理索引 {} 创建成功（分词器 {}，bulkBuild={}）", physical, analyzer.code(), bulkBuild);
        } catch (ResponseException re) {
            String body = readBodySafe(re.getResponse());
            if (body.contains("resource_already_exists_exception")) {
                log.info("[ES] 物理索引 {} 已存在，忽略重复创建", physical);
            } else {
                throw re;
            }
        }
    }

    /** 绑定别名（首次创建索引时使用） */
    public void addAlias(String alias, String physical) throws IOException {
        Request req = new Request("POST", "/_aliases");
        req.setJsonEntity(json.writeValueAsString(Map.of("actions",
                List.of(Map.of("add", Map.of("index", physical, "alias", alias))))));
        restClient.performRequest(req);
    }

    /**
     * 原子切换别名到新物理索引：
     * 别名已存在时一条 _aliases 请求内同时 remove 旧 + add 新（ES 保证原子）；
     * 旧版同名具体索引场景需先删旧索引（ES 不允许同名别名），仅迁移时出现毫秒级空窗。
     */
    public synchronized void switchAlias(String alias, String newPhysical) throws IOException {
        List<Map<String, Object>> actions = new ArrayList<>();
        boolean legacy = indexExists(alias) && !aliasExists(alias);
        if (legacy) {
            log.warn("[ES] 迁移旧版索引：删除具体索引 {} 并创建同名别名（一次性毫秒级窗口）", alias);
            deleteIndex(alias);
        }
        // 读别名：移除其下所有旧索引（按周架构可能有多个），只保留新索引
        for (String old : listIndices(alias)) {
            if (!old.equals(newPhysical)) {
                actions.add(Map.of("remove", Map.of("index", old, "alias", alias)));
            }
        }
        actions.add(Map.of("add", Map.of("index", newPhysical, "alias", alias)));
        // 写别名：从旧目标原子切到新索引
        String writeAlias = props.getEsWriteAlias();
        String oldWrite = currentAliasTarget(writeAlias);
        if (oldWrite != null && !oldWrite.equals(newPhysical)) {
            actions.add(Map.of("remove", Map.of("index", oldWrite, "alias", writeAlias)));
        }
        Map<String, Object> addWrite = new LinkedHashMap<>();
        addWrite.put("index", newPhysical);
        addWrite.put("alias", writeAlias);
        addWrite.put("is_write_index", true);
        actions.add(Map.of("add", addWrite));

        Request req = new Request("POST", "/_aliases");
        req.setJsonEntity(json.writeValueAsString(Map.of("actions", actions)));
        restClient.performRequest(req);
        log.info("[ES] 读别名 {} 与写别名 {} 已切换到物理索引 {}", alias, writeAlias, newPhysical);
    }

    /** 大批量灌入收尾：恢复自动刷新（按配置间隔，非硬编码 1s）并强制 refresh，保证切换前全部文档可检索 */
    public void finishBulkIndex(String physical) throws IOException {
        String refreshVal = normalizeRefresh(props.getEsRefreshInterval());
        if ("-1".equals(refreshVal)) {
            refreshVal = "1s"; // 收尾必须恢复自动刷新
        }
        Request set = new Request("PUT", "/" + physical + "/_settings");
        set.setJsonEntity("{\"index.refresh_interval\":\"" + refreshVal + "\"}");
        restClient.performRequest(set);
        refresh(physical);
    }

    public void refresh(String index) throws IOException {
        restClient.performRequest(new Request("POST", "/" + index + "/_refresh"));
    }

    /** 删除索引（尽力而为：不存在或网络异常仅记录，不抛出） */
    public void deleteIndex(String name) {
        try {
            restClient.performRequest(new Request("DELETE", "/" + name));
            log.info("[ES] 已删除索引 {}", name);
        } catch (ResponseException re) {
            log.debug("[ES] 删除索引 {} 返回 {}（可忽略）", name, re.getResponse() == null ? "?" : re.getResponse().getStatusLine());
        } catch (Exception e) {
            log.warn("[ES] 删除索引 {} 失败（忽略）: {}", name, e.getMessage());
        }
    }

    public boolean indexExists(String name) {
        try {
            return restClient.performRequest(new Request("HEAD", "/" + name)).getStatusLine().getStatusCode() == 200;
        } catch (Exception e) {
            return false;
        }
    }

    public boolean aliasExists(String alias) {
        return currentAliasTarget(alias) != null;
    }

    /** 别名当前指向的物理索引名；别名不存在或 ES 不可达返回 null */
    public String currentAliasTarget(String alias) {
        try {
            Response resp = restClient.performRequest(new Request("GET", "/_alias/" + alias));
            Map<String, Object> m = readMap(resp);
            if (m != null && !m.isEmpty() && !m.containsKey("error")) {
                return m.keySet().iterator().next();
            }
        } catch (ResponseException re) {
            log.debug("[ES] 别名 {} 不存在", alias);
        } catch (Exception e) {
            log.debug("[ES] 查询别名 {} 失败: {}", alias, e.getMessage());
        }
        return null;
    }

    /** 当前写索引：写别名指向的物理索引；无写别名时回退读别名目标；旧版布局返回同名具体索引 */
    public String currentPhysicalIndex() {
        String write = currentAliasTarget(props.getEsWriteAlias());
        if (write != null) {
            return write;
        }
        String alias = alias();
        String target = currentAliasTarget(alias);
        if (target != null) {
            return target;
        }
        return indexExists(alias) ? alias : null;
    }

    /** 探测 ES 是否安装了 analysis-ik 插件（10 秒缓存） */
    public boolean ikInstalled() {
        long now = System.currentTimeMillis();
        if (now - ikProbeAt < IK_PROBE_TTL_MS) {
            return ikProbeResult;
        }
        boolean found = false;
        try {
            Response resp = restClient.performRequest(new Request("GET", "/_nodes/plugins"));
            found = pluginNames(readMap(resp)).stream()
                    .anyMatch(n -> n.toLowerCase().contains("analysis-ik"));
        } catch (Exception e) {
            log.debug("[ES] 查询插件列表失败: {}", e.getMessage());
        }
        ikProbeAt = now;
        ikProbeResult = found;
        return found;
    }

    /** 从 _nodes/plugins 响应中提取插件名（纯函数，便于单测） */
    static List<String> pluginNames(Map<String, Object> resp) {
        List<String> names = new ArrayList<>();
        if (resp == null) {
            return names;
        }
        Object nodes = resp.get("nodes");
        if (!(nodes instanceof Map<?, ?> nm)) {
            return names;
        }
        for (Object node : nm.values()) {
            if (!(node instanceof Map<?, ?> nodeMap)) {
                continue;
            }
            Object plugins = nodeMap.get("plugins");
            if (!(plugins instanceof List<?> pl)) {
                continue;
            }
            for (Object p : pl) {
                if (p instanceof Map<?, ?> pm && pm.get("name") != null) {
                    names.add(String.valueOf(pm.get("name")));
                }
            }
        }
        return names;
    }

    /**
     * 识别物理索引使用的分词器：优先读 settings 里的自定义分析器定义，
     * 读不到（IK 直接引用内置分析器）则从索引命名规则反推。
     */
    public EsAnalyzer detectAnalyzer(String physical) {
        if (physical == null) {
            return null;
        }
        try {
            Response resp = restClient.performRequest(new Request("GET", "/" + physical + "/_settings"));
            Map<String, Object> settings = indexSettings(readMap(resp));
            EsAnalyzer detected = analyzerFromSettings(settings);
            if (detected != null) {
                return detected;
            }
        } catch (Exception e) {
            log.debug("[ES] 读取索引 {} 分词器设置失败: {}", physical, e.getMessage());
        }
        return EsAnalyzer.fromIndexName(physical);
    }

    /** 从 _settings 响应中取出 index.* 设置（纯函数，便于单测） */
    static Map<String, Object> indexSettings(Map<String, Object> resp) {
        if (resp == null || resp.isEmpty()) {
            return Map.of();
        }
        Object first = resp.values().iterator().next();
        if (!(first instanceof Map<?, ?> idx)) {
            return Map.of();
        }
        Object settings = idx.get("settings");
        if (!(settings instanceof Map<?, ?> sm)) {
            return Map.of();
        }
        // 嵌套结构：settings.index.*；扁平结构（flat_settings）不在此展开
        if (sm.get("index") instanceof Map<?, ?> im) {
            @SuppressWarnings("unchecked")
            Map<String, Object> nested = (Map<String, Object>) im;
            return nested;
        }
        return Map.of();
    }

    /** 从 index 设置里识别 ngram 自定义分析器或 IK 分析器类型（纯函数，便于单测） */
    static EsAnalyzer analyzerFromSettings(Map<String, Object> indexSettings) {
        if (indexSettings == null) {
            return null;
        }
        Object analysis = indexSettings.get("analysis");
        if (!(analysis instanceof Map<?, ?> am)) {
            return null;
        }
        Object analyzer = am.get("analyzer");
        if (!(analyzer instanceof Map<?, ?> anm)) {
            return null;
        }
        Object def = anm.get(EsAnalyzer.NGRAM_ANALYZER_NAME);
        if (def instanceof Map<?, ?> dm) {
            String type = String.valueOf(dm.get("type"));
            if ("custom".equalsIgnoreCase(type)) {
                String tokenizer = dm.get("tokenizer") == null ? "" : String.valueOf(dm.get("tokenizer"));
                if (tokenizer.toLowerCase().contains("ngram")) {
                    return EsAnalyzer.NGRAM;
                }
            }
            return EsAnalyzer.parseOrNull(type);
        }
        return null;
    }

    /** 集群健康：green/yellow 视为可用 */
    public boolean healthy() {
        try {
            Response resp = restClient.performRequest(new Request("GET", "/_cluster/health"));
            Map<String, Object> m = readMap(resp);
            Object status = m.get("status");
            return "green".equals(status) || "yellow".equals(status);
        } catch (Exception e) {
            log.debug("[ES] 健康检查失败: {}", e.getMessage());
            return false;
        }
    }

    /**
     * 供管理接口展示的索引状态快照。
     */
    public Map<String, Object> status() {
        String alias = alias();
        String writeAlias = props.getEsWriteAlias();
        String write = currentAliasTarget(writeAlias);
        String readTarget = currentAliasTarget(alias);
        boolean legacy = readTarget == null && indexExists(alias);
        String active = write != null ? write : (readTarget != null ? readTarget : (legacy ? alias : null));
        EsAnalyzer activeAnalyzer = active == null ? null : detectAnalyzer(active);
        if (legacy && activeAnalyzer == null) {
            activeAnalyzer = EsAnalyzer.NGRAM;
        }
        List<String> indices = legacy ? List.of() : listIndices(alias);
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("alias", alias);
        m.put("writeAlias", writeAlias);
        m.put("configuredAnalyzer", configuredAnalyzer().code());
        m.put("activeIndex", active);
        m.put("activeAnalyzer", activeAnalyzer == null ? null : activeAnalyzer.code());
        m.put("legacyLayout", legacy);
        m.put("ikInstalled", ikInstalled());
        // P1 单节点保守配置快照
        m.put("indexGranularity", props.getEsIndexGranularity());
        m.put("shards", props.getEsShards());
        m.put("replicas", props.getEsReplicas());
        m.put("retentionDays", Math.max(180, props.getEsRetentionDays()));
        m.put("ilmEnabled", props.isEsIlmEnabled());
        m.put("ilmPolicy", props.getEsIlmPolicy());
        m.put("currentWeek", currentWeekKey());
        m.put("indexCount", indices.size());
        m.put("indices", indices);
        // R1 字段治理：mapping 字段总数 / 上限 / 使用率（查询失败时 fieldCount=-1，不影响其余状态）
        m.putAll(fieldStats());
        return m;
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> readMap(Response resp) throws IOException {
        return json.readValue(readBody(resp), Map.class);
    }

    private String readBody(Response resp) throws IOException {
        return new String(resp.getEntity().getContent().readAllBytes(), StandardCharsets.UTF_8);
    }

    private String readBodySafe(Response resp) {
        if (resp == null) {
            return "";
        }
        try {
            return readBody(resp);
        } catch (Exception e) {
            return "";
        }
    }
}
