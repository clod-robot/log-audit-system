package com.audit.threatintel.parser;

import com.audit.entity.ThreatIoc;
import com.audit.threatintel.FeedParseException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/** TAXII 2.1 携带的 STIX 2.1 Bundle（indicator objects）→ IOC 列表；纯解析。 */
public final class TaxiiFeedParser implements FeedParser {

    private static final ObjectMapper JSON = new ObjectMapper();

    @Override
    public String format() {
        return "taxii";
    }

    @Override
    public List<ThreatIoc> parse(String raw, String defaultIocType, String source) {
        if (raw == null || raw.isBlank()) {
            throw new FeedParseException("TAXII 情报内容为空");
        }
        JsonNode root;
        try {
            root = JSON.readTree(raw);
        } catch (Exception e) {
            throw new FeedParseException("TAXII JSON 解析失败（格式错误或内容截断）: " + e.getMessage(), e);
        }
        if (root == null || root.isNull() || root.isMissingNode()) {
            throw new FeedParseException("TAXII 解析结果为空");
        }
        JsonNode objects = root.get("objects");
        if (objects == null || !objects.isArray()) {
            throw new FeedParseException("TAXII Bundle 缺少 objects 数组");
        }
        List<ThreatIoc> out = new ArrayList<>();
        for (JsonNode obj : objects) {
            if (!"indicator".equals(txt(obj, "type"))) continue;
            String pattern = txt(obj, "pattern");
            if (pattern == null || pattern.isBlank()) continue;
            Parsed p = parsePattern(pattern);
            if (p == null) continue;
            ThreatIoc ioc = new ThreatIoc();
            ioc.setIocType(p.type);
            ioc.setIocValue(p.value.toLowerCase(Locale.ROOT));
            ioc.setConfidence(obj.has("confidence") ? clamp(obj.get("confidence").asInt(70)) : 70);
            ioc.setSeverity(3);
            ioc.setSource(source == null ? "taxii" : source);
            ioc.setTags(txt(obj, "labels"));
            ioc.setEnabled(1);
            ioc.setCreateTime(LocalDateTime.now());
            out.add(ioc);
        }
        return out;
    }

    private record Parsed(String type, String value) {
    }

    /** 仅解析白名单 STIX 观察表达式，不执行任何表达式语言 */
    private static Parsed parsePattern(String pattern) {
        String p = pattern.trim().replaceFirst("^\\[", "");
        if (p.startsWith("ipv4-addr:value") || p.startsWith("ipv6-addr:value")) {
            return new Parsed("ip", extract(p));
        }
        if (p.startsWith("domain-name:value")) return new Parsed("domain", extract(p));
        if (p.startsWith("url:value")) return new Parsed("url", extract(p));
        if (p.contains("hashes.'SHA-256'")) return new Parsed("sha256", extract(p));
        if (p.contains("hashes.'MD5'")) return new Parsed("md5", extract(p));
        return null;
    }

    private static String extract(String p) {
        int a = p.indexOf('\'');
        int b = p.lastIndexOf('\'');
        return a >= 0 && b > a ? p.substring(a + 1, b).trim() : "";
    }

    private static String txt(JsonNode node, String field) {
        JsonNode v = node == null ? null : node.get(field);
        if (v == null || v.isNull()) return null;
        return v.isArray() ? v.toString() : v.asText();
    }

    private static int clamp(int v) {
        return Math.max(0, Math.min(100, v));
    }
}
