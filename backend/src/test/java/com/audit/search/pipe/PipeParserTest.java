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
    }
}
