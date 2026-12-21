package com.audit.search;

import com.audit.query.AuditLogQuery;
import com.audit.security.DataScopeHelper;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * ES 查询构造的确定性测试。重点验证数据范围过滤（安全红线）与 MySQL 版语义一致，
 * 任何情况下都不能因为配置缺失而放宽越权边界。
 */
@SuppressWarnings("unchecked")
class EsQueryBuilderTest {

    private static List<Map<String, Object>> filters(Map<String, Object> query) {
        Map<String, Object> bool = (Map<String, Object>) query.get("bool");
        return (List<Map<String, Object>>) bool.get("filter");
    }

    private static boolean hasTerm(List<Map<String, Object>> filters, String field, Object value) {
        for (Map<String, Object> f : filters) {
            Object t = f.get("term");
            if (t instanceof Map<?, ?> tm && value.equals(tm.get(field))) {
                return true;
            }
        }
        return false;
    }

    @Test
    void keywordBuildsMultiMatchWithNgramFields() {
        AuditLogQuery q = new AuditLogQuery();
        q.keyword = "登录失败";
        Map<String, Object> query = EsQueryBuilder.build(q);
        Map<String, Object> bool = (Map<String, Object>) query.get("bool");
        List<Map<String, Object>> must = (List<Map<String, Object>>) bool.get("must");
        assertFalse(must.isEmpty());
        Map<String, Object> mm = (Map<String, Object>) must.get(0).get("multi_match");
        assertEquals("登录失败", mm.get("query"));
        String[] fields = (String[]) mm.get("fields");
        assertTrue(fields.length > 0);
        assertTrue(String.join(",", fields).contains("rawMessage"));
    }

    @Test
    void allScopeAddsNoFilter() {
        AuditLogQuery q = new AuditLogQuery();
        q.scope = null; // ALL
        Map<String, Object> query = EsQueryBuilder.build(q);
        Map<String, Object> bool = (Map<String, Object>) query.get("bool");
        assertNull(bool.get("filter"), "ALL 范围不应有过滤条件");
        List<Map<String, Object>> must = (List<Map<String, Object>>) bool.get("must");
        assertNotNull(must);
        assertEquals("match_all", ((Map<?, ?>) must.get(0)).keySet().iterator().next());
    }

    @Test
    void selfScopeFiltersByUsername() {
        AuditLogQuery q = new AuditLogQuery();
        q.scope = new DataScopeHelper.Scope("SELF", "alice", null, false);
        List<Map<String, Object>> filters = filters(EsQueryBuilder.build(q));
        assertTrue(hasTerm(filters, "userName", "alice"), "SELF 必须限定到本人账号");
    }

    @Test
    void nodeScopeFiltersByNodeCode() {
        AuditLogQuery q = new AuditLogQuery();
        q.scope = new DataScopeHelper.Scope("NODE", "bob", "NODE-01", false);
        List<Map<String, Object>> filters = filters(EsQueryBuilder.build(q));
        assertTrue(hasTerm(filters, "nodeCode", "NODE-01"), "NODE 必须限定到本节点");
    }

    @Test
    void nodeScopeWithoutNodeAndNoUnassignedDeniesAll() {
        AuditLogQuery q = new AuditLogQuery();
        q.scope = new DataScopeHelper.Scope("NODE", "bob", null, false);
        List<Map<String, Object>> filters = filters(EsQueryBuilder.build(q));
        // 无节点且不允许未归属 => 恒 false（id=-1），绝不放宽为全量
        assertTrue(hasTerm(filters, "id", -1L), "无节点且不允许未归属时必须拒绝一切");
    }

    @Test
    void nodeScopeWithUnassignedUsesShould() {
        AuditLogQuery q = new AuditLogQuery();
        q.scope = new DataScopeHelper.Scope("NODE", "bob", "NODE-01", true);
        List<Map<String, Object>> filters = filters(EsQueryBuilder.build(q));
        boolean hasBoolShould = filters.stream().anyMatch(f -> f.get("bool") instanceof Map<?, ?> bm
                && bm.get("should") != null);
        assertTrue(hasBoolShould, "允许未归属时应使用 should(node=本节点 OR node 不存在)");
    }

    @Test
    void structuredConditionsBecomeTermsAndRanges() {
        AuditLogQuery q = new AuditLogQuery();
        q.logType = "syslog";
        q.threatLevel = 4;
        q.minRisk = 80;
        List<Map<String, Object>> filters = filters(EsQueryBuilder.build(q));
        assertTrue(hasTerm(filters, "logType", "syslog"));
        assertTrue(hasTerm(filters, "threatLevel", 4));
        boolean hasRiskRange = filters.stream().anyMatch(f -> f.get("range") instanceof Map<?, ?> rm
                && rm.get("riskScore") != null);
        assertTrue(hasRiskRange);
    }

    @Test
    void blankKeywordIsIgnored() {
        AuditLogQuery q = new AuditLogQuery();
        q.keyword = "   ";
        Map<String, Object> query = EsQueryBuilder.build(q);
        Map<String, Object> bool = (Map<String, Object>) query.get("bool");
        List<Map<String, Object>> must = (List<Map<String, Object>>) bool.get("must");
        assertEquals(1, must.size());
        // 空白 keyword 被忽略，退化为 match_all，绝不生成 multi_match
        assertEquals("match_all", must.get(0).keySet().iterator().next());
        assertFalse(must.get(0).containsKey("multi_match"));
    }

    @Test
    void keywordFieldsExcludeUselessKeywordSubfield() {
        // R1：rawMessage.keyword 是 keyword 字段（整段不分词），参与 multi_match 无召回还增加开销，必须移除
        AuditLogQuery q = new AuditLogQuery();
        q.keyword = "error";
        Map<String, Object> query = EsQueryBuilder.build(q);
        Map<String, Object> bool = (Map<String, Object>) query.get("bool");
        List<Map<String, Object>> must = (List<Map<String, Object>>) bool.get("must");
        Map<String, Object> mm = (Map<String, Object>) must.get(0).get("multi_match");
        String[] fields = (String[]) mm.get("fields");
        for (String f : fields) {
            assertFalse(f.startsWith("rawMessage.keyword"), "不应包含 rawMessage.keyword: " + f);
        }
        assertTrue(List.of(fields).contains("rawMessage^3"));
    }

    // ===== R2：dimensions 扩展维度过滤修复（此前忽略 field 与 op） =====

    private static String json(List<Map<String, Object>> filters) {
        try {
            return new com.fasterxml.jackson.databind.ObjectMapper().writeValueAsString(filters);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    @Test
    void dimensionEqUsesFieldNameInJsonPhrase() {
        AuditLogQuery q = new AuditLogQuery();
        q.dimensions = List.of(new AuditLogQuery.Dim("action", "eq", "login"));
        String j = json(filters(EsQueryBuilder.build(q)));
        assertTrue(j.contains("\\\"action\\\":\\\"login\\\""), "eq 必须把 field 编入 JSON 键值对短语: " + j);
        assertTrue(j.contains("minimum_should_match"), "eq 同时尝试字符串/数字两种 JSON 形态");
    }

    @Test
    void dimensionNeqWrapsMustNot() {
        AuditLogQuery q = new AuditLogQuery();
        q.dimensions = List.of(new AuditLogQuery.Dim("status", "neq", "ok"));
        String j = json(filters(EsQueryBuilder.build(q)));
        assertTrue(j.contains("must_not"));
        assertTrue(j.contains("\\\"status\\\":\\\"ok\\\""), j);
    }

    @Test
    void dimensionLikeRequiresFieldKeyAndValue() {
        AuditLogQuery q = new AuditLogQuery();
        q.dimensions = List.of(new AuditLogQuery.Dim("path", "like", "admin"));
        String j = json(filters(EsQueryBuilder.build(q)));
        assertTrue(j.contains("\\\"path\\\":"), "like 必须包含字段键短语: " + j);
        assertTrue(j.contains("admin"));
    }

    @Test
    void dimensionNumericRangeFailsFastInsteadOfSilentlyIgnoring() {
        AuditLogQuery q = new AuditLogQuery();
        q.dimensions = List.of(new AuditLogQuery.Dim("port", "gt", "1024"));
        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class, () -> EsQueryBuilder.build(q));
        assertTrue(ex.getMessage().contains("port"));
    }

    @Test
    void dimensionRejectsIllegalFieldNameAndOverlongValue() {
        AuditLogQuery bad = new AuditLogQuery();
        bad.dimensions = List.of(new AuditLogQuery.Dim("a\" or 1=1", "eq", "x"));
        assertThrows(IllegalArgumentException.class, () -> EsQueryBuilder.build(bad));

        AuditLogQuery longVal = new AuditLogQuery();
        longVal.dimensions = List.of(new AuditLogQuery.Dim("k", "eq", "x".repeat(201)));
        assertThrows(IllegalArgumentException.class, () -> EsQueryBuilder.build(longVal));
    }
}
