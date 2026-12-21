package com.audit.search;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/** R1 聚合字段白名单与条数上限 */
class LogAggregateSupportTest {

    @Test
    void normalizeFieldAcceptsWhitelistAndTrims() {
        assertEquals("sourceIp", LogAggregateSupport.normalizeField("  sourceIp "));
        assertEquals("threatLevel", LogAggregateSupport.normalizeField("threatLevel"));
    }

    @Test
    void normalizeFieldRejectsUnknownAndBlank() {
        IllegalArgumentException e1 = assertThrows(IllegalArgumentException.class,
                () -> LogAggregateSupport.normalizeField("rawMessage"));
        assertTrue(e1.getMessage().contains("不支持的聚合字段"));
        assertThrows(IllegalArgumentException.class, () -> LogAggregateSupport.normalizeField("extraJson"));
        assertThrows(IllegalArgumentException.class, () -> LogAggregateSupport.normalizeField("log_type; DROP TABLE"));
        assertThrows(IllegalArgumentException.class, () -> LogAggregateSupport.normalizeField("  "));
        assertThrows(IllegalArgumentException.class, () -> LogAggregateSupport.normalizeField(null));
    }

    @Test
    void normalizeSizeDefaultsAndClamps() {
        assertEquals(10, LogAggregateSupport.normalizeSize(0));
        assertEquals(10, LogAggregateSupport.normalizeSize(-3));
        assertEquals(50, LogAggregateSupport.normalizeSize(200));
        assertEquals(30, LogAggregateSupport.normalizeSize(30));
        assertFalse(LogAggregateSupport.ALLOWED_FIELDS.contains("rawMessage"));
    }
}
