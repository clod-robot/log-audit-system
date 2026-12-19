package com.audit.search;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * 分词器枚举解析与索引名反推的确定性测试。
 */
class EsAnalyzerTest {

    @Test
    void blankDefaultsToNgram() {
        assertEquals(EsAnalyzer.NGRAM, EsAnalyzer.parse(null));
        assertEquals(EsAnalyzer.NGRAM, EsAnalyzer.parse("   "));
    }

    @Test
    void parsesCaseInsensitiveAndTrimmed() {
        assertEquals(EsAnalyzer.NGRAM, EsAnalyzer.parse("ngram"));
        assertEquals(EsAnalyzer.IK_SMART, EsAnalyzer.parse("IK_SMART"));
        assertEquals(EsAnalyzer.IK_MAX_WORD, EsAnalyzer.parse(" ik_max_word "));
    }

    @Test
    void rejectsUnknownWithActionableMessage() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> EsAnalyzer.parse("jieba"));
        assertTrue(e.getMessage().contains("ik_smart"));
        assertTrue(e.getMessage().contains("ik_max_word"));
    }

    @Test
    void pluginRequirementFlags() {
        assertFalse(EsAnalyzer.NGRAM.requiresIkPlugin());
        assertTrue(EsAnalyzer.IK_SMART.requiresIkPlugin());
        assertTrue(EsAnalyzer.IK_MAX_WORD.requiresIkPlugin());
    }

    @Test
    void parseOrNullNeverThrows() {
        assertNull(EsAnalyzer.parseOrNull("unknown"));
        assertNull(EsAnalyzer.parseOrNull(null));
        assertEquals(EsAnalyzer.NGRAM, EsAnalyzer.parseOrNull("ngram"));
    }

    @Test
    void fromIndexNameDetectsAnalyzer() {
        assertEquals(EsAnalyzer.NGRAM, EsAnalyzer.fromIndexName("audit-log-fulltext-ngram-20261219120000123"));
        assertEquals(EsAnalyzer.IK_SMART, EsAnalyzer.fromIndexName("audit-log-fulltext-ik_smart-20261219120000123"));
        assertEquals(EsAnalyzer.IK_MAX_WORD, EsAnalyzer.fromIndexName("audit-log-fulltext-ik_max_word-20261219120000123"));
        assertNull(EsAnalyzer.fromIndexName("audit-log-fulltext"));
        assertNull(EsAnalyzer.fromIndexName(null));
    }
}
