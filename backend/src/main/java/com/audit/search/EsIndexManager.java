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
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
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

    /** 启动初始化：确保别名为统一检索入口；旧版无别名布局继续可用，待重建时迁移 */
    public void ensureReady() throws IOException {
        String alias = alias();
        EsAnalyzer configured = configuredAnalyzer();
        if (aliasExists(alias)) {
            String current = currentAliasTarget(alias);
            log.info("[ES] 别名 {} 已就绪 -> 物理索引 {}（配置分词器 {}）", alias, current, configured.code());
            return;
        }
        if (indexExists(alias)) {
            log.warn("[ES] 检测到旧版具体索引 {}（未使用别名架构）。检索/写入继续可用；"
                    + "请在「检索引擎」页执行一次重建以启用别名架构与可配置分词器", alias);
            return;
        }
        if (configured.requiresIkPlugin() && !ikInstalled()) {
            log.warn("[ES] 配置分词器 {} 需要 analysis-ik 插件，但当前 ES 未检测到该插件；"
                    + "请安装插件后执行重建，或将 AUDIT_ES_ANALYZER 改回 ngram", configured.code());
            return;
        }
        String physical = newPhysicalIndexName(alias, configured);
        createPhysicalIndex(physical, configured, false);
        addAlias(alias, physical);
        log.info("[ES] 初始化完成：创建物理索引 {}（分词器 {}）并绑定别名 {}", physical, configured.code(), alias);
    }

    public String alias() {
        return props.getEsIndex();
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

    /** 当前实际生效的分词器：别名指向的物理索引 > 旧版索引（ngram）> 配置值 */
    public EsAnalyzer effectiveAnalyzer() {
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
    static String buildIndexTemplate(EsAnalyzer analyzer, boolean bulkBuild) {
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
        return """
                {
                  "settings": {
                    "number_of_shards": 1,
                    "number_of_replicas": 0,
                    "refresh_interval": "%s"%s%s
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
                      "rawMessage": {"type": "text", "analyzer": "%s", "fields": {"keyword": {"type": "keyword", "ignore_above": 1024}}},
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
                """.formatted(bulkBuild ? "-1" : "1s", ngramSetting, analysisBlock,
                analyzerRef, analyzerRef, analyzerRef);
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
        req.setJsonEntity(buildIndexTemplate(analyzer, bulkBuild));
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
        String oldTarget = currentAliasTarget(alias);
        if (oldTarget != null) {
            if (!oldTarget.equals(newPhysical)) {
                actions.add(Map.of("remove", Map.of("index", oldTarget, "alias", alias)));
            }
            actions.add(Map.of("add", Map.of("index", newPhysical, "alias", alias)));
        } else if (indexExists(alias)) {
            log.warn("[ES] 迁移旧版索引：删除具体索引 {} 并创建同名别名（一次性毫秒级窗口）", alias);
            deleteIndex(alias);
            actions.add(Map.of("add", Map.of("index", newPhysical, "alias", alias)));
        } else {
            actions.add(Map.of("add", Map.of("index", newPhysical, "alias", alias)));
        }
        Request req = new Request("POST", "/_aliases");
        req.setJsonEntity(json.writeValueAsString(Map.of("actions", actions)));
        restClient.performRequest(req);
        log.info("[ES] 别名 {} 已切换到物理索引 {}", alias, newPhysical);
    }

    /** 大批量灌入收尾：恢复自动刷新并强制 refresh，保证切换前全部文档可检索 */
    public void finishBulkIndex(String physical) throws IOException {
        Request set = new Request("PUT", "/" + physical + "/_settings");
        set.setJsonEntity("{\"index.refresh_interval\":\"1s\"}");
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

    /** 当前服务索引：别名指向的物理索引；旧版布局返回同名具体索引；都没有返回 null */
    public String currentPhysicalIndex() {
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
        String target = currentAliasTarget(alias);
        boolean legacy = target == null && indexExists(alias);
        String active = target != null ? target : (legacy ? alias : null);
        EsAnalyzer activeAnalyzer = active == null ? null : detectAnalyzer(active);
        if (legacy && activeAnalyzer == null) {
            activeAnalyzer = EsAnalyzer.NGRAM;
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("alias", alias);
        m.put("configuredAnalyzer", configuredAnalyzer().code());
        m.put("activeIndex", active);
        m.put("activeAnalyzer", activeAnalyzer == null ? null : activeAnalyzer.code());
        m.put("legacyLayout", legacy);
        m.put("ikInstalled", ikInstalled());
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
