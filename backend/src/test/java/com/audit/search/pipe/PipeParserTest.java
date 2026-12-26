package com.audit.search.pipe;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/** 管道解析器：合法语法、白名单、DoS 上限。 */
class PipeParserTest {

    private final PipeParser parser = new PipeParser(4000, 8);

    @Test
    void parsesFullPipeline() {
        PipeModel.Query q = parser.parse("search threatLevel>=4 sourceIp=203.0.113.77 | "
                + "where userName like admin | stats count by sourceIp,userName | "
                + "sort count desc | top 5 by count | head 3");
        assertEquals(2, q.search().size());
        assertEquals("gte", q.search().get(0).op());
        assertEquals("203.0.113.77", q.search().get(1).value());
        assertEquals("like", q.where().get(0).op());
        assertEquals("count", q.agg().func());
        assertEquals(java.util.List.of("sourceIp", "userName"), q.groupBy());
        assertTrue(q.sort().desc());
        assertEquals(5, q.top());
        assertEquals("count", q.topField());
        assertEquals(3, q.head());
        assertEquals(3, q.allFilters().size());
    }

    @Test
    void parsesQuotedValueWithSpaces() {
        PipeModel.Query q = parser.parse("search eventName=\"login fail\" | head 2");
        assertEquals("login fail", q.search().get(0).value());
    }

    @Test
    void parsesSumAggregationOnNumericField() {
        PipeModel.Query q = parser.parse("search logType=SIEM | stats sum(riskScore) by userName");
        assertEquals("sum", q.agg().func());
        assertEquals("riskScore", q.agg().field());
    }

    @Test
    void rejectsUnknownFieldOperatorAndStage() {
        assertThrows(IllegalArgumentException.class, () -> parser.parse("search rawMessage=abc | head 2"));
        assertThrows(IllegalArgumentException.class, () -> parser.parse("search threatLevel~4 | head 2"));
        assertThrows(IllegalArgumentException.class, () -> parser.parse("search threatLevel=4 | eval x=1"));
        assertThrows(IllegalArgumentException.class, () -> parser.parse("search threatLevel=4 | stats sum(userName) by logType"));
    }

    @Test
    void enforcesDosLimits() {
        assertThrows(IllegalArgumentException.class, () -> new PipeParser(10, 8).parse("search threatLevel=4"));
        assertThrows(IllegalArgumentException.class, () -> new PipeParser(4000, 1).parse("search threatLevel=4 | head 2"));
        assertThrows(IllegalArgumentException.class, () -> parser.parse("search threatLevel=4 | head 0"));
        assertThrows(IllegalArgumentException.class, () -> parser.parse("search threatLevel=4 | head 1001"));
        // 超过最大段数（6 段 > 5）
        assertThrows(IllegalArgumentException.class, () -> new PipeParser(4000, 5).parse(
                "search threatLevel>=4 | where sourceIp=1.1.1.1 | and userName=admin | "
                        + "stats count by sourceIp | sort count desc | head 3"));
    }

    @Test
    void acceptsLegalStageOrderWithAndContinuation() {
        PipeModel.Query q = parser.parse("search threatLevel>=4 | where sourceIp=203.0.113.77 | "
                + "and userName like admin | stats count by sourceIp | sort count desc | head 3");
        assertEquals(1, q.search().size());
        assertEquals(2, q.where().size());
        assertEquals("userName", q.where().get(1).field());
        assertEquals("count", q.agg().func());
        assertEquals("count", q.sort().field());
        assertTrue(q.sort().desc());
        assertEquals(3, q.head());
    }

    @Test
    void supportsFilterAliasAndMultipleFilterStages() {
        PipeModel.Query q = parser.parse("search threatLevel>=4 | filter sourceIp=1.2.3.4 | "
                + "where userName=admin | head 2");
        assertEquals(2, q.where().size());
        assertEquals(2, q.head());
    }

    @Test
    void rejectsIllegalStageOrderAndDuplicates() {
        // 重复 stats / head / sort / top / search
        assertThrows(IllegalArgumentException.class, () -> parser.parse(
                "search threatLevel=4 | stats count by sourceIp | stats sum(riskScore) by sourceIp"));
        assertThrows(IllegalArgumentException.class, () -> parser.parse(
                "search threatLevel=4 | head 2 | head 3"));
        assertThrows(IllegalArgumentException.class, () -> parser.parse(
                "search threatLevel=4 | sort riskScore desc | sort riskScore asc"));
        assertThrows(IllegalArgumentException.class, () -> parser.parse(
                "search threatLevel=4 | top 2 by riskScore | top 3 by riskScore"));
        assertThrows(IllegalArgumentException.class, () -> parser.parse(
                "search threatLevel=4 | search riskScore>1"));
        // where 在 stats 之后
        assertThrows(IllegalArgumentException.class, () -> parser.parse(
                "search threatLevel=4 | stats count by sourceIp | where riskScore>1"));
        // sort 在 stats 之前
        assertThrows(IllegalArgumentException.class, () -> parser.parse(
                "search threatLevel=4 | sort riskScore desc | stats count by sourceIp"));
        // sort 之后不能再 where / top 之后不能再 sort / head 之后不能再 top
        assertThrows(IllegalArgumentException.class, () -> parser.parse(
                "search threatLevel=4 | sort riskScore desc | where threatLevel=5"));
        assertThrows(IllegalArgumentException.class, () -> parser.parse(
                "search threatLevel=4 | top 2 by riskScore | sort riskScore asc"));
        assertThrows(IllegalArgumentException.class, () -> parser.parse(
                "search threatLevel=4 | head 2 | top 3 by riskScore"));
        // search 不在首位
        assertThrows(IllegalArgumentException.class, () -> parser.parse(
                "where threatLevel=4 | search sourceIp=1.2.3.4"));
        // and 不能作为独立段出现在开头/结尾，也不能在 where 之前
        assertThrows(IllegalArgumentException.class, () -> parser.parse(
                "search threatLevel=4 | and sourceIp=1.2.3.4"));
        assertThrows(IllegalArgumentException.class, () -> parser.parse(
                "search threatLevel=4 | where riskScore>1 | and"));
        assertThrows(IllegalArgumentException.class, () -> parser.parse(
                "and threatLevel=4"));
        assertThrows(IllegalArgumentException.class, () -> parser.parse(
                "search threatLevel=4 | where riskScore>1 | and and sourceIp=1.2.3.4"));
    }
}
