package com.audit.search;

import com.audit.entity.AuditLog;
import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * ES 文档与实体互转测试：确保双写落 ES 的字段能无损还原为 AuditLog，
 * 日期格式与 EsIndexManager 的 mapping format 对齐。
 */
class EsDocumentMapperTest {

    private final EsDocumentMapper mapper = new EsDocumentMapper();

    @Test
    void roundTripPreservesAllFields() {
        AuditLog e = new AuditLog();
        e.setId(123L);
        e.setEventId("evt-abc");
        e.setLogTime(LocalDateTime.of(2026, 12, 19, 14, 25, 58));
        e.setLogType("syslog");
        e.setVendor("Huawei");
        e.setUserName("alice");
        e.setSourceIp("10.0.0.1");
        e.setRawMessage("user alice login failed from 10.0.0.1");
        e.setThreatLevel(4);
        e.setRiskScore(85);
        e.setNodeCode("NODE-01");
        e.setRepeatCount(3);
        e.setDeleted(0);

        Map<String, Object> doc = mapper.toDocument(e);
        AuditLog back = mapper.fromDocument(doc);

        assertEquals(e.getId(), back.getId());
        assertEquals(e.getEventId(), back.getEventId());
        assertEquals(e.getLogTime(), back.getLogTime());
        assertEquals(e.getVendor(), back.getVendor());
        assertEquals(e.getUserName(), back.getUserName());
        assertEquals(e.getSourceIp(), back.getSourceIp());
        assertEquals(e.getRawMessage(), back.getRawMessage());
        assertEquals(e.getThreatLevel(), back.getThreatLevel());
        assertEquals(e.getRiskScore(), back.getRiskScore());
        assertEquals(e.getNodeCode(), back.getNodeCode());
        assertEquals(e.getRepeatCount(), back.getRepeatCount());
    }

    @Test
    void nullDatesStayNull() {
        AuditLog e = new AuditLog();
        e.setId(1L);
        Map<String, Object> doc = mapper.toDocument(e);
        assertNull(doc.get("logTime"));
        assertNull(doc.get("createTime"));
        AuditLog back = mapper.fromDocument(doc);
        assertNull(back.getLogTime());
    }

    @Test
    void dateFormatMatchesMapping() {
        AuditLog e = new AuditLog();
        e.setLogTime(LocalDateTime.of(2026, 1, 2, 3, 4, 5));
        Map<String, Object> doc = mapper.toDocument(e);
        assertEquals("2026-01-02 03:04:05", doc.get("logTime"));
    }

    @Test
    void engineSwitchFlagReflectsConfig() {
        SearchProperties p = new SearchProperties();
        assertFalse(p.isElasticsearch(), "默认应为 mysql 版本");
        p.setEngine("elasticsearch");
        assertTrue(p.isElasticsearch());
        p.setEngine("ELASTICSEARCH");
        assertTrue(p.isElasticsearch(), "引擎名应大小写不敏感");
    }
}
