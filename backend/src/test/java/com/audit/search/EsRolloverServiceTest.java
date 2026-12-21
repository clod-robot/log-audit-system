package com.audit.search;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * 按周索引滚动的纯函数测试：周键解析，保证兜底清理只删本系统管理的过期周索引。
 */
class EsRolloverServiceTest {

    @Test
    void weekKeyParsedFromWeeklyIndexName() {
        assertEquals("2026W52", EsRolloverService.weekKeyFromIndex("audit-log-fulltext-ngram-2026W52-153000"));
        assertEquals("2027W01", EsRolloverService.weekKeyFromIndex("audit-log-fulltext-ik_smart-2027W01-093000"));
        assertEquals("2026W05", EsRolloverService.weekKeyFromIndex("audit-log-fulltext-ngram-2026W05"));
    }

    @Test
    void weekKeyNullForNonWeeklyIndex() {
        assertNull(EsRolloverService.weekKeyFromIndex(null));
        assertNull(EsRolloverService.weekKeyFromIndex("audit-log-fulltext-ngram-20261215120000123"));
        assertNull(EsRolloverService.weekKeyFromIndex("some-other-index"));
    }

    @Test
    void currentWeekKeyFormat() {
        assertTrue(EsIndexManager.currentWeekKey().matches("\\d{4}W\\d{2}"));
    }
}
