package com.audit.search;

import com.audit.entity.AuditLog;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import org.springframework.stereotype.Component;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * AuditLog 与 ES 文档（JSON）互转。
 *
 * <p>日期统一格式化为 {@code yyyy-MM-dd HH:mm:ss}，与 EsIndexManager 的 mapping format 对齐。
 * 使用 LinkedHashMap 保持字段顺序稳定，便于构造 bulk NDJSON。</p>
 */
@Component
public class EsDocumentMapper {

    private static final DateTimeFormatter DF = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
    private final ObjectMapper json = new ObjectMapper().registerModule(new JavaTimeModule());

    /** 实体 -> ES 源文档 */
    public Map<String, Object> toDocument(AuditLog e) {
        Map<String, Object> d = new LinkedHashMap<>();
        d.put("id", e.getId());
        d.put("eventId", e.getEventId());
        d.put("logTime", fmt(e.getLogTime()));
        d.put("logType", e.getLogType());
        d.put("vendor", e.getVendor());
        d.put("product", e.getProduct());
        d.put("eventName", e.getEventName());
        d.put("eventCategory", e.getEventCategory());
        d.put("sourceIp", e.getSourceIp());
        d.put("destIp", e.getDestIp());
        d.put("sourcePort", e.getSourcePort());
        d.put("destPort", e.getDestPort());
        d.put("protocol", e.getProtocol());
        d.put("userName", e.getUserName());
        d.put("hostName", e.getHostName());
        d.put("threatLevel", e.getThreatLevel());
        d.put("riskScore", e.getRiskScore());
        d.put("rawMessage", e.getRawMessage());
        d.put("ruleId", e.getRuleId());
        d.put("ruleName", e.getRuleName());
        d.put("geoCountry", e.getGeoCountry());
        d.put("geoCity", e.getGeoCity());
        d.put("extraJson", e.getExtraJson());
        d.put("parseStatus", e.getParseStatus());
        d.put("parserName", e.getParserName());
        d.put("watermark", e.getWatermark());
        d.put("repeatCount", e.getRepeatCount());
        d.put("lastTime", fmt(e.getLastTime()));
        d.put("nodeCode", e.getNodeCode());
        d.put("createTime", fmt(e.getCreateTime()));
        d.put("deleted", e.getDeleted() == null ? 0 : e.getDeleted());
        return d;
    }

    /** ES 源文档 -> 实体 */
    public AuditLog fromDocument(Map<String, Object> d) {
        AuditLog e = new AuditLog();
        e.setId(asLong(d.get("id")));
        e.setEventId(str(d.get("eventId")));
        e.setLogTime(parse(d.get("logTime")));
        e.setLogType(str(d.get("logType")));
        e.setVendor(str(d.get("vendor")));
        e.setProduct(str(d.get("product")));
        e.setEventName(str(d.get("eventName")));
        e.setEventCategory(str(d.get("eventCategory")));
        e.setSourceIp(str(d.get("sourceIp")));
        e.setDestIp(str(d.get("destIp")));
        e.setSourcePort(asInt(d.get("sourcePort")));
        e.setDestPort(asInt(d.get("destPort")));
        e.setProtocol(str(d.get("protocol")));
        e.setUserName(str(d.get("userName")));
        e.setHostName(str(d.get("hostName")));
        e.setThreatLevel(asInt(d.get("threatLevel")));
        e.setRiskScore(asInt(d.get("riskScore")));
        e.setRawMessage(str(d.get("rawMessage")));
        e.setRuleId(asLong(d.get("ruleId")));
        e.setRuleName(str(d.get("ruleName")));
        e.setGeoCountry(str(d.get("geoCountry")));
        e.setGeoCity(str(d.get("geoCity")));
        e.setExtraJson(str(d.get("extraJson")));
        e.setParseStatus(str(d.get("parseStatus")));
        e.setParserName(str(d.get("parserName")));
        e.setWatermark(str(d.get("watermark")));
        e.setRepeatCount(asInt(d.get("repeatCount")));
        e.setLastTime(parse(d.get("lastTime")));
        e.setNodeCode(str(d.get("nodeCode")));
        e.setCreateTime(parse(d.get("createTime")));
        e.setDeleted(asInt(d.get("deleted")));
        return e;
    }

    public String writeDocuments(List<Map<String, Object>> docs) throws Exception {
        return json.writeValueAsString(docs);
    }

    public Map<String, Object> readMap(String s) throws Exception {
        return json.readValue(s, new TypeReference<Map<String, Object>>() {
        });
    }

    public ObjectMapper objectMapper() {
        return json;
    }

    private static String fmt(LocalDateTime t) {
        return t == null ? null : t.format(DF);
    }

    private static LocalDateTime parse(Object v) {
        if (v == null) return null;
        String s = String.valueOf(v);
        if (s.isBlank()) return null;
        try {
            return LocalDateTime.parse(s, DF);
        } catch (Exception ignored) {
            try {
                return LocalDateTime.ofInstant(java.time.Instant.ofEpochMilli(Long.parseLong(s)),
                        java.time.ZoneId.systemDefault());
            } catch (Exception ignored2) {
                return null;
            }
        }
    }

    private static String str(Object v) {
        return v == null ? null : String.valueOf(v);
    }

    private static Integer asInt(Object v) {
        if (v == null) return null;
        try {
            return v instanceof Number n ? n.intValue() : Integer.valueOf(String.valueOf(v));
        } catch (Exception e) {
            return null;
        }
    }

    private static Long asLong(Object v) {
        if (v == null) return null;
        try {
            return v instanceof Number n ? n.longValue() : Long.valueOf(String.valueOf(v));
        } catch (Exception e) {
            return null;
        }
    }
}
