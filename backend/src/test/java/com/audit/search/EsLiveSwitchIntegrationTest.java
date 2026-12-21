package com.audit.search;

import com.audit.common.PageResult;
import com.audit.common.Result;
import com.audit.entity.AuditLog;
import com.audit.mapper.AuditLogMapper;
import com.audit.query.AuditLogQuery;
import com.audit.security.DataScopeHelper;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.http.HttpHost;
import org.elasticsearch.client.Request;
import org.elasticsearch.client.Response;
import org.elasticsearch.client.RestClient;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * 真实 Elasticsearch 集成验证（默认跳过，不依赖 ES 的常规单测不受影响）。
 *
 * <p>启用方式：{@code mvn -Dtest=EsLiveSwitchIntegrationTest -Des.live.url=http://127.0.0.1:9200 test}
 * （可选 {@code -Des.live.keep=true} 保留测试索引供人工 curl 检查）。</p>
 *
 * <p>用 Mock 的 {@link AuditLogMapper} 模拟 MySQL 游标读数，其余组件
 * （EsIndexManager / EsReindexService / ElasticsearchSearchEngine / 管理控制器）
 * 全部走真实 ES HTTP，验证：</p>
 * <ol>
 *   <li>初始 ngram 索引 + 别名创建；</li>
 *   <li>通过管理接口一键切到 ik_smart：异步全量回灌、原子切别名、旧索引清理；</li>
 *   <li>中文检索效果差异：ngram 搜"数据库"会误命中"数据仓库"，ik_smart 只命中真正含"数据库"的日志；</li>
 *   <li>切回 ngram，别名继续原子切换，文档条数、数据范围过滤不回归；</li>
 *   <li>旧版"别名同名具体索引"迁移到别名架构。</li>
 * </ol>
 */
@EnabledIfSystemProperty(named = "es.live.url", matches = ".+")
class EsLiveSwitchIntegrationTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    private RestClient client;
    private SearchProperties props;
    private EsDocumentMapper docMapper;
    private EsIndexManager indexManager;
    private EsReindexService reindexService;
    private ElasticsearchSearchEngine engine;
    private SearchController.EsAdminController controller;
    private String alias;

    /** 构造 129 条测试日志（id 1..129），其中 3 条为中文语义验证样本，其余为分页填充数据 */
    private static List<AuditLog> dataset() {
        List<AuditLog> rows = new ArrayList<>();
        rows.add(log(1L, "evt-db-1", "数据库连接池耗尽告警",
                "数据库连接失败：连接池耗尽 jdbc:mysql://10.0.0.5:3306", "alice", "10.0.0.5", "db-01", "N1",
                LocalDateTime.of(2026, 12, 19, 10, 0, 0)));
        rows.add(log(2L, "evt-dw-2", "数据仓库同步任务启动",
                "数据仓库 ETL 同步任务开始执行，来源 10.0.0.6", "bob", "10.0.0.6", "dw-01", "N2",
                LocalDateTime.of(2026, 12, 19, 10, 0, 5)));
        rows.add(log(3L, "evt-ssh-3", "SSH 登录失败",
                "Failed password for root from 192.168.1.10 port 55222 ssh2", "root", "192.168.1.10", "linux-01", "N1",
                LocalDateTime.of(2026, 12, 19, 10, 0, 10)));
        for (long i = 4; i <= 129; i++) {
            rows.add(log(i, "evt-fill-" + i, "常规心跳事件",
                    "heartbeat from 10.0.1." + (i % 200) + " seq " + i, "svc",
                    "10.0.1." + (i % 200), "node-" + (i % 5), "N1",
                    LocalDateTime.of(2026, 12, 19, 10, 1, 0).plusSeconds(i)));
        }
        return rows;
    }

    private static AuditLog log(long id, String eventId, String eventName, String rawMessage,
                                String userName, String sourceIp, String hostName, String nodeCode,
                                LocalDateTime logTime) {
        AuditLog e = new AuditLog();
        e.setId(id);
        e.setEventId(eventId);
        e.setLogTime(logTime);
        e.setLogType("syslog");
        e.setVendor("TestVendor");
        e.setProduct("TestProduct");
        e.setEventName(eventName);
        e.setEventCategory("security");
        e.setSourceIp(sourceIp);
        e.setDestIp("10.0.0.10");
        e.setSourcePort(50000 + (int) (id % 1000));
        e.setDestPort(3306);
        e.setProtocol("TCP");
        e.setUserName(userName);
        e.setHostName(hostName);
        e.setThreatLevel(3);
        e.setRiskScore(70);
        e.setRawMessage(rawMessage);
        e.setRuleId(1001L);
        e.setRuleName("测试规则");
        e.setGeoCountry("CN");
        e.setGeoCity("Shanghai");
        e.setExtraJson("{\"scene\":\"test\"}");
        e.setParseStatus("PARSED");
        e.setParserName("test-parser");
        e.setWatermark("wm-" + id);
        e.setRepeatCount(1);
        e.setLastTime(logTime);
        e.setNodeCode(nodeCode);
        e.setCreateTime(logTime);
        e.setDeleted(0);
        return e;
    }

    /** 从 -Des.live.url 初始化整套真实 ES 组件（MySQL mapper 用 Mock 模拟游标读数） */
    private void init(String alias, List<AuditLog> rows) {
        String url = System.getProperty("es.live.url");
        URI uri = URI.create(url);
        String scheme = uri.getScheme() == null ? "http" : uri.getScheme();
        String host = uri.getHost();
        int port = uri.getPort() > 0 ? uri.getPort() : 9200;

        this.alias = alias;
        this.client = RestClient.builder(new HttpHost(host, port, scheme)).build();
        deleteAll(alias);

        this.props = new SearchProperties();
        props.setEngine("elasticsearch");
        props.setEsHosts(host + ":" + port);
        props.setEsScheme(scheme);
        props.setEsIndex(alias);
        props.setEsAnalyzer("ngram");
        props.setEsBulkSize(40); // 小于数据量，强制走多批游标回灌
        props.setEsTimeoutMs(15000);
        // 本集成测试只验证 MySQL 回灌 + 分词器切换；归档回灌由 ArchiveReplayServiceTest 单独覆盖
        props.setEsReplayArchives(false);

        this.docMapper = new EsDocumentMapper();
        AuditLogMapper mapper = mock(AuditLogMapper.class);
        when(mapper.scanAfter(anyLong(), anyInt())).thenAnswer(inv -> {
            long lastId = inv.getArgument(0);
            int limit = inv.getArgument(1);
            return rows.stream()
                    .filter(r -> r.getId() > lastId)
                    .sorted(Comparator.comparing(AuditLog::getId))
                    .limit(limit)
                    .collect(Collectors.toList());
        });
        when(mapper.selectMaxId()).thenAnswer(inv ->
                rows.stream().mapToLong(AuditLog::getId).max().orElse(0L));

        this.indexManager = new EsIndexManager(client, props);
        this.reindexService = new EsReindexService(mapper, docMapper, indexManager, client, props,
                mock(ArchiveReplayService.class));
        this.engine = new ElasticsearchSearchEngine(client, props, docMapper, indexManager,
                new com.audit.metrics.SearchMetrics());
        this.controller = new SearchController.EsAdminController(
                reindexService, mock(EsLogIndexWriter.class), indexManager);
    }

    @Test
    void ngramSwitchToIkSmartAndBackWithAtomicAlias() throws Exception {
        try {
            init("audit-log-it", dataset());

            // ---------- 1. 初始化：ngram 物理索引 + 稳定别名 ----------
            indexManager.ensureReady();
            String initIdx = indexManager.currentPhysicalIndex();
            assertNotNull(initIdx, "初始化后应创建 ngram 物理索引");
            assertTrue(initIdx.startsWith(alias + "-ngram-"), "物理索引命名应按分词器区分: " + initIdx);
            assertTrue(indexManager.ikInstalled(), "测试 ES 应已安装 analysis-ik 插件");
            assertEquals("ngram", indexManager.status().get("activeAnalyzer"));
            assertEquals(Boolean.FALSE, indexManager.status().get("legacyLayout"));
            assertEquals(0L, total(null), "ensureReady 只建空索引，首轮数据需由 /reindex 从 MySQL 回灌");

            // 首次灌数据：管理接口 /reindex（沿用当前生效分词器 ngram，异步全量回灌）
            Result<Map<String, Object>> r0 = controller.reindex();
            assertEquals(200, r0.getCode(), "首次回灌应受理: " + r0.getMessage());
            String ngramIdx = String.valueOf(r0.getData().get("targetIndex"));
            assertTrue(ngramIdx.startsWith(alias + "-ngram-"));
            Map<String, Object> st0 = waitDone(60000);
            assertEquals("DONE", st0.get("phase"));
            assertEquals("success", st0.get("lastResult"));
            assertEquals(129L, ((Number) st0.get("lastCount")).longValue(), "首次回灌应写入全部 129 条");
            assertEquals(ngramIdx, indexManager.currentAliasTarget(alias));
            assertFalse(indexManager.indexExists(initIdx), "切换成功后空初始索引应被清理");
            assertEquals(129L, total(null));
            List<String> ngramHitDatabase = searchEventIds("数据库");
            assertEquals(2, ngramHitDatabase.size(),
                    "ngram 子串切分下搜'数据库'应同时命中'数据库'和'数据仓库'（误命中）: " + ngramHitDatabase);
            assertTrue(ngramHitDatabase.containsAll(List.of("evt-db-1", "evt-dw-2")));
            System.out.println("[LIVE-ES] ① ngram 索引=" + ngramIdx + "，搜'数据库'命中=" + ngramHitDatabase);

            // ---------- 2. 管理接口一键切 ik_smart（异步蓝绿重建 + 原子切别名） ----------
            Result<Map<String, Object>> r1 = controller.reanalyze("ik_smart");
            assertEquals(200, r1.getCode(), "切换 ik_smart 应受理: " + r1.getMessage());
            String ikIdx = String.valueOf(r1.getData().get("targetIndex"));
            assertTrue(ikIdx.startsWith(alias + "-ik_smart-"), "目标索引应为 ik_smart 物理索引: " + ikIdx);

            Map<String, Object> st1 = waitDone(60000);
            assertEquals("DONE", st1.get("phase"));
            assertEquals("success", st1.get("lastResult"));
            assertEquals(129L, ((Number) st1.get("lastCount")).longValue(), "重建后应回灌全部 129 条");
            assertEquals(ikIdx, indexManager.currentAliasTarget(alias), "别名应原子指向新 ik_smart 索引");
            assertFalse(indexManager.indexExists(ngramIdx), "切换成功后旧 ngram 索引应被删除");
            assertEquals("ik_smart", indexManager.status().get("activeAnalyzer"));
            assertEquals(1, indices(alias).size(), "别名架构下同一时刻只保留一个物理索引");

            List<String> ikHitDatabase = searchEventIds("数据库");
            assertEquals(List.of("evt-db-1"), ikHitDatabase,
                    "ik_smart 词级分词下搜'数据库'只应命中真正含'数据库'的日志，不应误命中'数据仓库': " + ikHitDatabase);
            List<String> ikHitWarehouse = searchEventIds("数据仓库");
            assertEquals(List.of("evt-dw-2"), ikHitWarehouse,
                    "ik_smart 搜'数据仓库'应精确命中数据仓库日志: " + ikHitWarehouse);
            assertEquals(129L, total(null), "切换后文档总数应保持一致");
            System.out.println("[LIVE-ES] ② ik_smart 索引=" + ikIdx + "，搜'数据库'命中=" + ikHitDatabase
                    + "，搜'数据仓库'命中=" + ikHitWarehouse);

            // 数据范围 SELF 下推 ES filter，切换分词器后不得越权
            AuditLogQuery selfQ = new AuditLogQuery();
            selfQ.scope = new DataScopeHelper.Scope("SELF", "alice", null, false);
            PageResult<AuditLog> selfR = engine.search(selfQ, 1, 50);
            assertEquals(1, selfR.getTotal(), "SELF 范围只应看到 alice 自己的 1 条日志");
            assertEquals("evt-db-1", selfR.getList().get(0).getEventId());

            // 管理接口状态快照
            Result<Map<String, Object>> status = controller.esStatus();
            assertEquals(200, status.getCode());
            assertEquals("ik_smart", status.getData().get("activeAnalyzer"));
            assertEquals(Boolean.TRUE, status.getData().get("ikInstalled"));
            assertEquals(3, ((List<?>) status.getData().get("analyzers")).size(), "应返回 3 个可选分词器");

            // 非法分词器：接口 400 且不得卡住 running 标志
            Result<Map<String, Object>> bad = controller.reanalyze("bogus");
            assertEquals(400, bad.getCode());
            assertFalse(reindexService.isRunning(), "参数非法不得残留 running 标志");

            // ---------- 3. 再切回 ngram ----------
            Result<Map<String, Object>> r2 = controller.reanalyze("ngram");
            assertEquals(200, r2.getCode(), "切回 ngram 应受理: " + r2.getMessage());
            String backIdx = String.valueOf(r2.getData().get("targetIndex"));
            assertTrue(backIdx.startsWith(alias + "-ngram-"));
            assertNotEquals(ngramIdx, backIdx, "应创建新的物理索引，不复用已删除的旧索引");
            Map<String, Object> st2 = waitDone(60000);
            assertEquals("success", st2.get("lastResult"));
            assertEquals(129L, ((Number) st2.get("lastCount")).longValue());
            assertEquals(backIdx, indexManager.currentAliasTarget(alias));
            assertFalse(indexManager.indexExists(ikIdx), "切换后旧 ik_smart 索引应被删除");
            assertEquals("ngram", indexManager.status().get("activeAnalyzer"));
            assertEquals(129L, total(null));
            List<String> backHit = searchEventIds("数据库");
            assertEquals(2, backHit.size(), "切回 ngram 后应恢复子串召回（含'数据仓库'误命中）: " + backHit);
            assertEquals(1, indices(alias).size());
            System.out.println("[LIVE-ES] ③ 切回 ngram 新索引=" + backIdx + "，搜'数据库'命中=" + backHit
                    + "，旧 ik_smart 索引已删除=" + !indexManager.indexExists(ikIdx));

        } finally {
            cleanup();
        }
    }

    @Test
    void legacyConcreteIndexMigratesToAliasOnRebuild() throws Exception {
        try {
            init("audit-log-it-legacy", dataset());

            // 模拟升级前旧布局：与别名同名的具体索引（内置 ngram），没有别名
            Request create = new Request("PUT", "/" + alias);
            create.setJsonEntity(EsIndexManager.buildIndexTemplate(EsAnalyzer.NGRAM, false));
            client.performRequest(create);
            Map<String, Object> doc = docMapper.toDocument(dataset().get(0));
            Request putDoc = new Request("PUT", "/" + alias + "/_doc/evt-db-1?refresh=true");
            putDoc.setJsonEntity(JSON.writeValueAsString(doc));
            client.performRequest(putDoc);

            indexManager.ensureReady(); // 检测到旧版具体索引：不强删，保持可用
            assertNull(indexManager.currentAliasTarget(alias), "旧布局下不应存在别名");
            assertEquals(Boolean.TRUE, indexManager.status().get("legacyLayout"));
            assertEquals("ngram", indexManager.status().get("activeAnalyzer"));
            assertEquals(1L, total(null), "迁移前旧索引中只有手工写入的 1 条");
            System.out.println("[LIVE-ES] ④ 旧布局检测通过：具体索引 " + alias + " 可直接检索（legacyLayout=true）");

            // 执行一次重建即迁移到别名架构并切换分词器
            Result<Map<String, Object>> r = controller.reanalyze("ik_smart");
            assertEquals(200, r.getCode(), "旧布局迁移应受理: " + r.getMessage());
            String newIdx = String.valueOf(r.getData().get("targetIndex"));
            Map<String, Object> st = waitDone(60000);
            assertEquals("success", st.get("lastResult"));
            assertEquals(List.of(newIdx), indices(alias), "迁移后应只剩新物理索引，同名具体索引已被删除");
            assertEquals(newIdx, indexManager.currentAliasTarget(alias));
            assertEquals("ik_smart", indexManager.status().get("activeAnalyzer"));
            assertEquals(Boolean.FALSE, indexManager.status().get("legacyLayout"));
            assertEquals(129L, total(null), "迁移后应从 MySQL 回灌全部 129 条");
            assertEquals(List.of("evt-db-1"), searchEventIds("数据库"));
            System.out.println("[LIVE-ES] ⑤ 旧布局迁移完成：别名 " + alias + " -> " + newIdx + "（ik_smart），全量 129 条");
        } finally {
            cleanup();
        }
    }

    // ---------------- helpers ----------------

    private Map<String, Object> waitDone(long timeoutMs) throws Exception {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            Map<String, Object> st = reindexService.status();
            if (Boolean.FALSE.equals(st.get("running")) && !"running".equals(st.get("lastResult"))) {
                return st;
            }
            Thread.sleep(100);
        }
        fail("等待重建完成超时，当前状态: " + reindexService.status());
        return null;
    }

    private long total(String keyword) {
        AuditLogQuery q = new AuditLogQuery();
        q.keyword = keyword;
        return engine.search(q, 1, 200).getTotal();
    }

    private List<String> searchEventIds(String keyword) {
        AuditLogQuery q = new AuditLogQuery();
        q.keyword = keyword;
        PageResult<AuditLog> r = engine.search(q, 1, 200);
        return r.getList().stream()
                .map(AuditLog::getEventId)
                .sorted()
                .collect(Collectors.toList());
    }

    private List<String> indices(String prefix) throws Exception {
        try {
            Response resp = client.performRequest(new Request("GET", "/_cat/indices/" + prefix + "*?format=json&h=index"));
            String body = new String(resp.getEntity().getContent().readAllBytes(), StandardCharsets.UTF_8);
            List<Map<String, Object>> list = JSON.readValue(body, new TypeReference<>() {
            });
            List<String> names = new ArrayList<>();
            for (Map<String, Object> m : list) {
                names.add(String.valueOf(m.get("index")));
            }
            return names;
        } catch (org.elasticsearch.client.ResponseException e) {
            if (e.getResponse() != null && e.getResponse().getStatusLine().getStatusCode() == 404) {
                return List.of();
            }
            throw e;
        }
    }

    private void deleteAll(String prefix) {
        try {
            for (String idx : indices(prefix)) {
                client.performRequest(new Request("DELETE", "/" + idx));
            }
        } catch (Exception ignored) {
            // 清理失败留给下一次断言/人工处理
        }
    }

    private void cleanup() {
        try {
            if (client == null) {
                return;
            }
            if (Boolean.getBoolean("es.live.keep")) {
                System.out.println("[LIVE-ES] 保留测试索引供检查: " + indices(alias));
            } else {
                deleteAll(alias);
            }
        } catch (Exception ignored) {
            // ignore
        } finally {
            if (client != null) {
                try {
                    client.close();
                } catch (Exception ignored) {
                }
            }
            if (reindexService != null) {
                reindexService.shutdown();
            }
        }
    }
}
