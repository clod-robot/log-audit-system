package com.audit.search;

import com.audit.entity.AuditLog;
import com.fasterxml.jackson.core.JsonGenerator;
import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;

import static org.junit.jupiter.api.Assertions.*;

/**
 * OPT-E3：流式写出 {@link EsDocumentMapper#writeDocument} 必须与 {@link EsDocumentMapper#toDocument} 完全等价。
 * 任何字段增删改顺序/类型不同都会被这里拦住。
 */
class EsDocumentMapperStreamTest {

    private final EsDocumentMapper mapper = new EsDocumentMapper();

    private String stream(AuditLog e) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (JsonGenerator gen = mapper.objectMapper().getFactory().createGenerator(out)) {
            gen.disable(JsonGenerator.Feature.AUTO_CLOSE_TARGET);
            mapper.writeDocument(gen, e);
        }
        return out.toString(StandardCharsets.UTF_8);
    }

    private JsonNode toNode(AuditLog e) {
        return mapper.objectMapper().valueToTree(mapper.toDocument(e));
    }

    private static AuditLog full() {
        AuditLog e = new AuditLog();
        e.setId(987654321L);
        e.setEventId("evt-stream-1");
        e.setLogTime(LocalDateTime.of(2026, 12, 29, 9, 30, 15));
        e.setLogType("syslog");
        e.setVendor("Huawei");
        e.setProduct("USG");
        e.setEventName("登录失败");
        e.setEventCategory("AUTH");
        e.setSourceIp("10.1.2.3");
        e.setDestIp("10.4.5.6");
        e.setSourcePort(51234);
        e.setDestPort(22);
        e.setProtocol("TCP");
        e.setUserName("alice");
        e.setHostName("web-01");
        e.setThreatLevel(4);
        e.setRiskScore(85);
        e.setRawMessage("user alice login failed \"quoted\" \\ backslash \n newline");
        e.setRuleId(1001L);
        e.setRuleName("SSH 暴力破解");
        e.setGeoCountry("CN");
        e.setGeoCity("Beijing");
        e.setExtraJson("{\"action\":\"login\",\"ok\":false}");
        e.setParseStatus("PARSED");
        e.setParserName("ssh");
        e.setWatermark("w-1");
        e.setRepeatCount(3);
        e.setLastTime(LocalDateTime.of(2026, 12, 29, 9, 31, 0));
        e.setNodeCode("NODE-01");
        e.setCreateTime(LocalDateTime.of(2026, 12, 29, 9, 30, 16));
        e.setDeleted(0);
        return e;
    }

    @Test
    void fullEntityStreamEqualsMap() throws Exception {
        AuditLog e = full();
        JsonNode streamed = mapper.objectMapper().readTree(stream(e));
        JsonNode expected = toNode(e);
        // 数值节点类型（Int/Long）在 readTree 与 valueToTree 间可能不同，按 JSON 文本比较最严格：
        // 字段名、顺序、取值、字符串转义全部一致才算通过
        assertEquals(expected.toString(), streamed.toString());
        assertEquals(mapper.objectMapper().writeValueAsString(mapper.toDocument(e)), stream(e));
        // 字段顺序也必须一致（NDJSON 可读性与排查便利）
        java.util.List<String> a = new java.util.ArrayList<>();
        streamed.fieldNames().forEachRemaining(a::add);
        java.util.List<String> b = new java.util.ArrayList<>();
        expected.fieldNames().forEachRemaining(b::add);
        assertEquals(b, a);
    }

    @Test
    void nullFieldsStreamAsNull() throws Exception {
        AuditLog e = new AuditLog();
        e.setId(1L);
        JsonNode streamed = mapper.objectMapper().readTree(stream(e));
        assertEquals(toNode(e).toString(), streamed.toString());
        assertTrue(streamed.has("rawMessage"));
        assertTrue(streamed.get("rawMessage").isNull());
        // deleted 为空时 toDocument 兜底为 0，流式写也必须一致
        assertEquals(0, streamed.get("deleted").asInt());
        assertEquals(0, toNode(e).get("deleted").asInt());
    }
}
