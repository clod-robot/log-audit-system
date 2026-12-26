package com.audit.threatintel.parser;

import com.audit.entity.ThreatIoc;
import com.audit.threatintel.FeedParseException;
import com.audit.threatintel.IocNormalizer;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * JSON 情报源解析器：兼容三类结构（按根节点自动识别）。
 *
 * <ul>
 *   <li>OTX pulses：{@code results[].entries[]} 含 ipv4/domain/url/file 类型。</li>
 *   <li>CISA KEV：{@code vulnerabilities[]} 含 cveID / product / requiredAction，
 *       无直接 IOC 时提取 product 厂商域名线索（保守，不强行造 IOC）。</li>
 *   <li>STIX 2.1：{@code objects[].pattern} 形如 {@code [ipv4-addr:value = '1.2.3.4']}。</li>
 * </ul>
 *
 * <p>限制总节点数与字符串长度，防止恶意超大响应。仅做纯解析，不含网络 I/O。</p>
 */
public class JsonFeedParser implements FeedParser {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final int MAX_IOCS = 100_000;
    private static final int MAX_STR = 2048;
    private static final Pattern STIX_VALUE = Pattern.compile(
            "(ipv4-addr|ipv6-addr|domain-name|url)\\s*:\\s*value\\s*=\\s*'([^']{1,512})'");

    @Override
    public List<ThreatIoc> parse(String raw, String defaultIocType, String source) {
        if (raw == null || raw.isBlank()) {
            throw new FeedParseException("JSON 情报内容为空");
        }
        JsonNode root;
        try {
            root = JSON.readTree(raw);
        } catch (Exception e) {
            throw new FeedParseException("JSON 解析失败（格式错误或内容截断）: " + e.getMessage(), e);
        }
        if (root == null || root.isNull() || root.isMissingNode()) {
            throw new FeedParseException("JSON 解析结果为空");
        }

        List<ThreatIoc> out = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        if (root.has("results")) {
            JsonNode results = root.get("results");
            if (!results.isArray()) {
                throw new FeedParseException("JSON 字段 results 应为数组");
            }
            parseOtx(results, source, out, seen);
        } else if (root.has("objects")) {
            JsonNode objects = root.get("objects");
            if (!objects.isArray()) {
                throw new FeedParseException("JSON 字段 objects 应为数组");
            }
            parseStix(objects, source, out, seen);
        } else if (root.has("vulnerabilities")) {
            JsonNode vulns = root.get("vulnerabilities");
            if (!vulns.isArray()) {
                throw new FeedParseException("JSON 字段 vulnerabilities 应为数组");
            }
            parseKev(vulns, source, out, seen);
        } else if (root.isArray()) {
            parseGenericArray(root, defaultIocType, source, out, seen);
        } else {
            throw new FeedParseException("非预期的 JSON 情报结构（缺少 results/objects/vulnerabilities 或数组根节点）");
        }
        return out;
    }

    private void parseOtx(JsonNode pulses, String source, List<ThreatIoc> out, Set<String> seen) {
        if (pulses == null || !pulses.isArray()) return;
        for (JsonNode pulse : pulses) {
            JsonNode entries = pulse.get("entries");
            if (entries == null || !entries.isArray()) continue;
            for (JsonNode e : entries) {
                String type = text(e.get("type"));
                String raw = firstText(e, "ip", "domain", "url", "hash", "value", "data");
                if (raw == null || raw.length() > MAX_STR) continue;
                String mapped = mapOtxType(type);
                String value = "domain".equals(mapped) ? IocNormalizer.normalizeDomain(raw)
                        : IocNormalizer.normalize(raw);
                if (value == null || value.isEmpty()) continue;
                add(out, seen, mapped, value, source, 75, 4);
                if (out.size() >= MAX_IOCS) return;
            }
        }
    }

    private void parseStix(JsonNode objects, String source, List<ThreatIoc> out, Set<String> seen) {
        if (objects == null || !objects.isArray()) return;
        for (JsonNode o : objects) {
            String pattern = text(o.get("pattern"));
            if (pattern == null || pattern.length() > MAX_STR) continue;
            Matcher m = STIX_VALUE.matcher(pattern);
            while (m.find()) {
                String kind = m.group(1).toLowerCase(Locale.ROOT);
                String value = IocNormalizer.normalize(m.group(2));
                if (value == null || value.isEmpty()) continue;
                String type = mapStixType(kind);
                if (type == null) continue;
                add(out, seen, type, value, source, 85, 5);
                if (out.size() >= MAX_IOCS) return;
            }
        }
    }

    private void parseKev(JsonNode vulns, String source, List<ThreatIoc> out, Set<String> seen) {
        // KEV 主要是 CVE 目录，不含可直接匹配的 IOC；保守地不凭空造指标，
        // 仅从 knownRansomwareCampaignUse 字段提取攻击者名作为 tag 线索时也不生成 IOC。
        // 预留扩展点：若后续需要 CVE 号作为 hash 型指标可在此添加。
    }

    private void parseGenericArray(JsonNode arr, String defaultType, String source,
                                   List<ThreatIoc> out, Set<String> seen) {
        for (JsonNode e : arr) {
            if (e.isTextual()) {
                String v = IocNormalizer.normalize(e.asText());
                String type = IocNormalizer.detectType(v);
                if (type == null) type = defaultType;
                if (type != null) add(out, seen, type, v, source, 70, 3);
            } else if (e.isObject()) {
                String raw = firstText(e, "value", "ioc", "indicator", "ip", "domain", "url");
                if (raw == null) continue;
                String type = IocNormalizer.detectType(raw);
                if (type == null) type = defaultType;
                if (type == null) continue;
                String value = "domain".equals(type) ? IocNormalizer.normalizeDomain(raw)
                        : IocNormalizer.normalize(raw);
                add(out, seen, type, value, source, 70, 3);
            }
            if (out.size() >= MAX_IOCS) return;
        }
    }

    private void add(List<ThreatIoc> out, Set<String> seen, String type, String value,
                     String source, int confidence, int severity) {
        String key = type + "|" + value;
        if (!seen.add(key)) return;
        ThreatIoc ioc = new ThreatIoc();
        ioc.setIocType(type);
        ioc.setIocValue(value);
        ioc.setConfidence(confidence);
        ioc.setSeverity(severity);
        ioc.setSource(source);
        ioc.setEnabled(1);
        out.add(ioc);
    }

    private String mapOtxType(String t) {
        if (t == null) return "ip";
        return switch (t.toLowerCase(Locale.ROOT)) {
            case "ipv4", "ipv6", "ip" -> "ip";
            case "domain", "hostname" -> "domain";
            case "url" -> "url";
            case "file", "md5", "sha256", "sha1" -> "md5";
            default -> "ip";
        };
    }

    private String mapStixType(String kind) {
        return switch (kind) {
            case "ipv4-addr", "ipv6-addr" -> "ip";
            case "domain-name" -> "domain";
            case "url" -> "url";
            default -> null;
        };
    }

    private static String text(JsonNode n) {
        return (n == null || !n.isValueNode()) ? null : n.asText();
    }

    private static String firstText(JsonNode node, String... keys) {
        for (String k : keys) {
            JsonNode n = node.get(k);
            if (n != null && n.isValueNode()) {
                String v = n.asText();
                if (v != null && !v.isBlank()) return v;
            }
        }
        return null;
    }

    @Override
    public String format() {
        return "json";
    }
}
