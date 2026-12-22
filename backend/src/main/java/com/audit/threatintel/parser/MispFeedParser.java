package com.audit.threatintel.parser;

import com.audit.entity.ThreatIoc;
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
        if (raw == null || raw.isBlank()) return List.of();
        try {
            JsonNode root = JSON.readTree(raw);
            JsonNode event = root.has("Event") ? root.get("Event") : root;
            JsonNode attrs = event == null ? null : event.get("Attribute");
            if (attrs == null || !attrs.isArray()) return List.of();
            int confidence = 70;
            if (event != null && event.has("threat_level_id")) {
                // MISP 威胁等级 1(high)~4(low) → 置信度 90/80/70/60
                int level = event.get("threat_level_id").asInt(3);
                confidence = switch (level) {
                    case 1 -> 90;
                    case 2 -> 80;
                    case 3 -> 70;
                    default -> 60;
                };
            }
            List<ThreatIoc> out = new ArrayList<>();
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
                ioc.setSeverity(event != null && event.has("threat_level_id") ? Math.max(1, 5 - event.get("threat_level_id").asInt(3)) : 3);
                ioc.setSource(source == null ? "misp" : source);
                ioc.setTags(txt(attr, "category"));
                ioc.setEnabled(1);
                ioc.setCreateTime(LocalDateTime.now());
                out.add(ioc);
            }
            return out;
        } catch (Exception e) {
            return List.of();
        }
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
