package com.audit.search;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * 索引模板与分词器识别相关纯函数测试：
 * 保证 ngram 与 IK 模式只切换文本分析器，结构化字段/数据范围字段映射完全一致，
 * 且模板始终是合法 JSON。
 */
@SuppressWarnings("unchecked")
class EsIndexManagerTemplateTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    private static Map<String, Object> parse(String json) throws Exception {
        return JSON.readValue(json, Map.class);
    }

    private static Map<String, Object> map(Object o) {
        return (Map<String, Object>) o;
    }

    @Test
    void ngramTemplateDefinesCustomAnalyzerAndBindsTextFields() throws Exception {
        Map<String, Object> t = parse(EsIndexManager.buildIndexTemplate(EsAnalyzer.NGRAM, false));
        Map<String, Object> settings = map(t.get("settings"));
        // OPT-E1：默认刷新间隔 10s（ES 默认 1s 会持续制造小 segment）；translog 默认 async；merge 线程 1
        assertEquals("10s", settings.get("refresh_interval"));
        assertEquals("async", settings.get("index.translog.durability"));
        assertEquals("5s", settings.get("index.translog.sync_interval"));
        assertEquals(1, settings.get("index.merge.scheduler.max_thread_count"));
        assertEquals(Boolean.TRUE, settings.containsKey("analysis"));

        Map<String, Object> analysis = map(settings.get("analysis"));
        Map<String, Object> analyzer = map(map(analysis.get("analyzer")).get("audit_text"));
        assertEquals("custom", analyzer.get("type"));
        assertEquals("audit_ngram_tok", analyzer.get("tokenizer"));
        Map<String, Object> tokenizer = map(map(analysis.get("tokenizer")).get("audit_ngram_tok"));
        assertEquals("ngram", tokenizer.get("type"));
        assertEquals(1, tokenizer.get("min_gram"));
        assertEquals(2, tokenizer.get("max_gram"));

        Map<String, Object> props = map(map(t.get("mappings")).get("properties"));
        assertEquals("audit_text", map(props.get("rawMessage")).get("analyzer"));
        // OPT-E2：rawMessage 不再带 .keyword 子域（未被任何查询/排序/聚合引用，去掉一条全文写放大）
        assertFalse(map(props.get("rawMessage")).containsKey("fields"), "rawMessage 不应再有 keyword 子域");
        assertEquals("audit_text", map(map(map(props.get("eventName")).get("fields")).get("text")).get("analyzer"));
        assertEquals("audit_text", map(props.get("extraJson")).get("analyzer"));
    }

    @Test
    void bulkBuildDisablesRefresh() throws Exception {
        Map<String, Object> settings = map(parse(EsIndexManager.buildIndexTemplate(EsAnalyzer.NGRAM, true)).get("settings"));
        assertEquals("-1", settings.get("refresh_interval"));
    }

    @Test
    void ikTemplatesUseBuiltinAnalyzerWithoutNgramBlocks() throws Exception {
        for (EsAnalyzer ik : List.of(EsAnalyzer.IK_SMART, EsAnalyzer.IK_MAX_WORD)) {
            Map<String, Object> t = parse(EsIndexManager.buildIndexTemplate(ik, false));
            Map<String, Object> settings = map(t.get("settings"));
            assertNull(settings.get("analysis"), "IK 模式不应再定义 ngram 自定义分析器");
            assertFalse(settings.containsKey("index.max_ngram_diff"));

            Map<String, Object> props = map(map(t.get("mappings")).get("properties"));
            assertEquals(ik.code(), map(props.get("rawMessage")).get("analyzer"));
            assertEquals(ik.code(), map(map(map(props.get("eventName")).get("fields")).get("text")).get("analyzer"));
            assertEquals(ik.code(), map(props.get("extraJson")).get("analyzer"));

            // 结构化与数据范围字段必须与 ngram 模式完全一致（权限过滤语义不变）
            assertEquals("keyword", map(props.get("nodeCode")).get("type"));
            assertEquals("keyword", map(props.get("userName")).get("type"));
            assertEquals("keyword", map(props.get("sourceIp")).get("type"));
            assertEquals("integer", map(props.get("deleted")).get("type"));
            assertEquals("long", map(props.get("id")).get("type"));
        }
    }

    @Test
    void physicalIndexNameEncodesAnalyzerAndAlias() {
        String n = EsIndexManager.newPhysicalIndexName("audit-log-fulltext", EsAnalyzer.IK_SMART);
        assertTrue(n.startsWith("audit-log-fulltext-ik_smart-"));
        assertEquals(EsAnalyzer.IK_SMART, EsAnalyzer.fromIndexName(n));
    }

    @Test
    void configurableShardsReplicasAndIlmBoundInTemplate() throws Exception {
        Map<String, Object> t = parse(EsIndexManager.buildIndexTemplate(EsAnalyzer.NGRAM, false, 3, 0, "audit-log-ilm"));
        Map<String, Object> settings = map(t.get("settings"));
        assertEquals(3, settings.get("number_of_shards"));
        assertEquals(0, settings.get("number_of_replicas"));
        assertEquals("audit-log-ilm", settings.get("index.lifecycle.name"));

        // 副本数可配置；ILM 关闭时不写 lifecycle
        Map<String, Object> replicated = map(parse(EsIndexManager.buildIndexTemplate(
                EsAnalyzer.NGRAM, false, 6, 1, null)).get("settings"));
        assertEquals(6, replicated.get("number_of_shards"));
        assertEquals(1, replicated.get("number_of_replicas"));
        assertFalse(replicated.containsKey("index.lifecycle.name"));
    }

    @Test
    void illegalShardsFallbackToOne() throws Exception {
        Map<String, Object> settings = map(parse(EsIndexManager.buildIndexTemplate(
                EsAnalyzer.NGRAM, false, 0, -1, null)).get("settings"));
        assertEquals(1, settings.get("number_of_shards"));
        assertEquals(0, settings.get("number_of_replicas"));
    }

    @Test
    void weeklyIndexNameEncodesAnalyzerAndWeek() {
        String n = EsIndexManager.newWeeklyIndexName("audit-log-fulltext", EsAnalyzer.NGRAM, "2026w52");
        assertTrue(n.startsWith("audit-log-fulltext-ngram-2026w52-"), n);
        assertEquals(EsAnalyzer.NGRAM, EsAnalyzer.fromIndexName(n));
        assertTrue(n.matches(".*-2026w52-\\d{6}$"), n);
    }

    @Test
    void pluginNamesExtractedFromNodesPluginsResponse() {
        Map<String, Object> resp = Map.of("nodes", Map.of("n1", Map.of("plugins", List.of(
                Map.of("name", "analysis-ik", "version", "8.12.2"),
                Map.of("name", "repository-s3")))));
        assertEquals(List.of("analysis-ik", "repository-s3"), EsIndexManager.pluginNames(resp));
        assertTrue(EsIndexManager.pluginNames(null).isEmpty());
        assertTrue(EsIndexManager.pluginNames(Map.of()).isEmpty());
    }

    @Test
    void analyzerDetectedFromSettings() {
        Map<String, Object> ngramSettings = map(Map.of("analysis", Map.of("analyzer", Map.of("audit_text",
                Map.of("type", "custom", "tokenizer", "audit_ngram_tok")))));
        assertEquals(EsAnalyzer.NGRAM, EsIndexManager.analyzerFromSettings(ngramSettings));

        Map<String, Object> ikSettings = map(Map.of("analysis", Map.of("analyzer", Map.of("audit_text",
                Map.of("type", "ik_smart")))));
        assertEquals(EsAnalyzer.IK_SMART, EsIndexManager.analyzerFromSettings(ikSettings));

        assertNull(EsIndexManager.analyzerFromSettings(Map.of()));
        assertNull(EsIndexManager.analyzerFromSettings(null));
    }

    @Test
    void indexSettingsUnwrapsNestedResponse() {
        Map<String, Object> resp = map(Map.of("audit-log-fulltext-ngram-1", Map.of("settings",
                Map.of("index", Map.of("number_of_shards", "1", "analysis", Map.of("analyzer", Map.of()))))));
        Map<String, Object> s = EsIndexManager.indexSettings(resp);
        assertEquals("1", s.get("number_of_shards"));
        assertTrue(EsIndexManager.indexSettings(Map.of()).isEmpty());
        assertTrue(EsIndexManager.indexSettings(null).isEmpty());
    }

    @Test
    void templateCarriesFieldLimitAndSlowlogSettings() throws Exception {
        String json = EsIndexManager.buildIndexTemplate(EsAnalyzer.NGRAM, false, 3, 0, "audit-log-fulltext-ilm", 150, "3s");
        Map<String, Object> settings = map(parse(json).get("settings"));
        assertEquals(150, settings.get("index.mapping.total_fields.limit"));
        assertEquals("3s", settings.get("index.search.slowlog.threshold.query.warn"));
        assertEquals("1s", settings.get("index.search.slowlog.threshold.fetch.warn"));
        assertEquals("5s", settings.get("index.indexing.slowlog.threshold.index.warn"));
        assertEquals("audit-log-fulltext-ilm", settings.get("index.lifecycle.name"));
        // 分片/副本可配保持不变
        assertEquals(3, settings.get("number_of_shards"));
        assertEquals(0, settings.get("number_of_replicas"));
    }

    @Test
    void defaultTemplateUsesDefaultFieldLimitAndSlowlog() throws Exception {
        Map<String, Object> settings = map(parse(EsIndexManager.buildIndexTemplate(EsAnalyzer.NGRAM, false)).get("settings"));
        assertEquals(EsIndexManager.DEFAULT_TOTAL_FIELDS_LIMIT, settings.get("index.mapping.total_fields.limit"));
        assertEquals(EsIndexManager.DEFAULT_SLOWLOG_QUERY_WARN, settings.get("index.search.slowlog.threshold.query.warn"));
    }

    @Test
    void writeSideSettingsAreConfigurableAndSanitized() throws Exception {
        Map<String, Object> s = map(parse(EsIndexManager.buildIndexTemplate(EsAnalyzer.NGRAM, false,
                1, 0, null, 200, "2s", "30s", "request", "1s", 4)).get("settings"));
        assertEquals("30s", s.get("refresh_interval"));
        assertEquals("request", s.get("index.translog.durability"));
        assertFalse(s.containsKey("index.translog.sync_interval"), "request 模式不写 sync_interval");
        assertEquals(4, s.get("index.merge.scheduler.max_thread_count"));

        // 非法值回退默认，保证模板仍是合法 JSON 且不会把配置注入带进 ES
        Map<String, Object> safe = map(parse(EsIndexManager.buildIndexTemplate(EsAnalyzer.NGRAM, false,
                1, 0, null, 200, "2s", "1s\",\"evil\":true", "bogus", "x", 0)).get("settings"));
        assertEquals(EsIndexManager.DEFAULT_REFRESH_INTERVAL, safe.get("refresh_interval"));
        assertEquals(EsIndexManager.DEFAULT_TRANSLOG_DURABILITY, safe.get("index.translog.durability"));
        assertEquals(EsIndexManager.DEFAULT_TRANSLOG_SYNC_INTERVAL, safe.get("index.translog.sync_interval"));
        assertEquals(EsIndexManager.DEFAULT_MERGE_MAX_THREADS, safe.get("index.merge.scheduler.max_thread_count"));

        assertEquals("-1", EsIndexManager.normalizeRefresh("-1"));
        assertEquals("500ms", EsIndexManager.normalizeRefresh(" 500ms "));
        assertEquals("10s", EsIndexManager.normalizeRefresh("99999999s"));
        assertEquals("request", EsIndexManager.normalizeDurability("REQUEST"));
        assertEquals("async", EsIndexManager.normalizeDurability("evil"));
        assertEquals("5s", EsIndexManager.normalizeSyncInterval("5m"));
    }

    @Test
    void bulkBuildOverridesRefreshButKeepsOtherWriteSettings() throws Exception {
        Map<String, Object> s = map(parse(EsIndexManager.buildIndexTemplate(EsAnalyzer.NGRAM, true,
                1, 0, null, 200, "2s", "30s", "async", "5s", 1)).get("settings"));
        assertEquals("-1", s.get("refresh_interval"));
        assertEquals("async", s.get("index.translog.durability"));
    }

    @Test
    void slowlogConfigSanitizedAgainstInjection() {
        assertEquals("2s", EsIndexManager.normalizeSlowlog(null));
        assertEquals("2s", EsIndexManager.normalizeSlowlog(""));
        assertEquals("500ms", EsIndexManager.normalizeSlowlog("500ms"));
        assertEquals("1m", EsIndexManager.normalizeSlowlog(" 1m "));
        // 非法/注入形态一律回退默认，保证模板仍是合法 JSON
        assertEquals("2s", EsIndexManager.normalizeSlowlog("2s\", \"evil\": true"));
        assertEquals("2s", EsIndexManager.normalizeSlowlog("abc"));
        assertEquals("2s", EsIndexManager.normalizeSlowlog("99999999s")); // 位数超限
    }
}
