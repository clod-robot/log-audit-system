package com.audit.threatintel.parser;

import com.audit.entity.ThreatIoc;
import com.audit.threatintel.FeedParseException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/** MISP event JSON（含 Event.Attribute 列表）→ IOC 列表；纯解析，不做 I/O。 */
public final class MispFeedParser implements FeedParser {

    private static final ObjectMapper JSON = new ObjectMapper();

    @Override
    public String format() {
        return "misp";
    }

    @Override
    public List<ThreatIoc> parse(String raw, String defaultIocType, String source) {
        if (raw == null || raw.isBlank()) {
            throw new FeedParseException("MISP 情报内容为空");
        }
        JsonNode root;
        try {
            root = JSON.readTree(raw);
        } catch (Exception e) {
            throw new FeedParseException("MISP JSON 解析失败（格式错误或内容截断）: " + e.getMessage(), e);
        }
        if (root == null || root.isNull() || root.isMissingNode()) {
            throw new FeedParseException("MISP 解析结果为空");
        }

        List<JsonNode> events = new ArrayList<>();
        if (root.has("Event")) {
            events.add(root.get("Event"));
        } else if (root.has("response") && root.get("response").isArray()) {
            for (JsonNode item : root.get("response")) {
                events.add(item.has("Event") ? item.get("Event") : item);
            }
        } else if (root.isArray()) {
            for (JsonNode item : root) {
                events.add(item.has("Event") ? item.get("Event") : item);
            }
        } else if (root.has("Attribute")) {
            events.add(root);
        } else {
            throw new FeedParseException("非预期的 MISP 响应结构（缺少 Event/Attribute）");
        }

        List<ThreatIoc> out = new ArrayList<>();
        for (JsonNode event : events) {
            if (event == null || event.isNull()) {
                throw new FeedParseException("MISP Event 为空");
            }
            JsonNode attrs = event.get("Attribute");
            if (attrs == null || !attrs.isArray()) {
                throw new FeedParseException("MISP Event 缺少 Attribute 数组");
            }
            int confidence = 70;
            if (event.has("threat_level_id")) {
                // MISP 威胁等级 1(high)~4(low) → 置信度 90/80/70/60
                int level = event.get("threat_level_id").asInt(3);
                confidence = switch (level) {
                    case 1 -> 90;
                    case 2 -> 80;
                    case 3 -> 70;
                    default -> 60;
                };
            }
            for (JsonNode attr : attrs) {
                String type = txt(attr, "type");
                String value = txt(attr, "value");
                if (value == null || value.isBlank()) continue;
                String mapped = mapType(type, defaultIocType);
                if (mapped == null) continue;
                ThreatIoc ioc = new ThreatIoc();
                ioc.setIocType(mapped);
                ioc.setIocValue(value.trim().toLowerCase(Locale.ROOT));
                ioc.setConfidence(attr.has("confidence") ? clamp(attr.get("confidence").asInt(confidence)) : confidence);
                ioc.setSeverity(event.has("threat_level_id") ? Math.max(1, 5 - event.get("threat_level_id").asInt(3)) : 3);
                ioc.setSource(source == null ? "misp" : source);
                ioc.setTags(txt(attr, "category"));
                ioc.setEnabled(1);
                ioc.setCreateTime(LocalDateTime.now());
                out.add(ioc);
            }
        }
        return out;
    }

    private static String mapType(String mispType, String fallback) {
        if (mispType == null) return fallback;
        String t = mispType.toLowerCase(Locale.ROOT);
        if (t.startsWith("ip")) return "ip";
        if (t.startsWith("domain")) return "domain";
        if (t.startsWith("url")) return "url";
        if (t.contains("md5")) return "md5";
        if (t.contains("sha256")) return "sha256";
        if (t.contains("sha1")) return "sha1";
        return fallback;
    }

    private static String txt(JsonNode node, String field) {
        JsonNode v = node == null ? null : node.get(field);
        return v == null || v.isNull() ? null : v.asText();
    }

    private static int clamp(int v) {
        return Math.max(0, Math.min(100, v));
    }
}
