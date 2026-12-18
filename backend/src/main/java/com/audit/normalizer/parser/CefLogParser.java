package com.audit.normalizer.parser;

import com.audit.normalizer.model.ParseContext;
import com.audit.normalizer.model.ParseResult;
import com.audit.normalizer.spi.LogParser;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 一级解析：CEF（Common Event Format，ArcSight 系安全设备标准）
 *
 * <p>报文结构：{@code CEF:Version|Vendor|Product|DeviceVersion|SignatureID|Name|Severity|Extension}
 * Extension 为空格分隔的 key=value，值内可包含转义字符。</p>
 */
public final class CefLogParser implements LogParser {

    /** 扩展字段：key=value，value 支持 \= 转义，遇到下一个 key= 结束 */
    private static final Pattern EXTENSION = Pattern.compile(
            "([A-Za-z0-9_.\\-]+)=((?:\\\\=|\\\\[^=]|[^\\s])*)(?=\\s+[A-Za-z0-9_.\\-]+=|$)");

    /** CEF 短字段名到统一字段名的映射 */
    private static final Map<String, String> SHORT_KEYS = Map.ofEntries(
            Map.entry("src", "source_ip"),
            Map.entry("dst", "dest_ip"),
            Map.entry("spt", "source_port"),
            Map.entry("dpt", "dest_port"),
            Map.entry("suser", "user_name"),
            Map.entry("duser", "target_user_name"),
            Map.entry("act", "action"),
            Map.entry("msg", "message"),
            Map.entry("proto", "protocol"),
            Map.entry("app", "app_name"),
            Map.entry("request", "url"),
            Map.entry("cat", "event_category"),
            Map.entry("outcome", "event_outcome"),
            Map.entry("shost", "source_hostname"),
            Map.entry("dhost", "dest_hostname"),
            Map.entry("smac", "source_mac"),
            Map.entry("dmac", "dest_mac"),
            Map.entry("sntdom", "user_domain"),
            Map.entry("filePath", "file_path"),
            Map.entry("fname", "file_name"),
            Map.entry("fsize", "file_size"),
            Map.entry("fileHash", "file_sha1"),
            Map.entry("cn1", "event_count"),
            Map.entry("deviceExternalId", "device_name"),
            Map.entry("dvchost", "host_name"),
            Map.entry("cs1", "policy_name"),
            Map.entry("cs2", "rule_name"),
            Map.entry("cs3", "attack_type"),
            Map.entry("cs4", "malware_name"),
            Map.entry("cs5", "cve_id")
    );

    @Override
    public String name() {
        return "cef";
    }

    @Override
    public int order() {
        return 20;
    }

    @Override
    public double score(ParseContext context) {
        return context.getTrimmed().regionMatches(true, 0, "CEF:", 0, 4) ? 1.0 : 0;
    }

    @Override
    public ParseResult parse(ParseContext context) {
        String text = context.getTrimmed();
        String[] header = text.split("\\|", 8);
        if (header.length < 7) {
            return null;
        }
        Map<String, Object> fields = new LinkedHashMap<>();
        fields.put("vendor", header[1].trim());
        fields.put("product", header[2].trim());
        fields.put("device_version", header[3].trim());
        fields.put("signature_id", header[4].trim());
        fields.put("event_name", header[5].trim());
        Integer threat = ParserSupport.severityToThreat(header[6].trim());
        if (threat != null) {
            fields.put("threat_level", threat);
            fields.put("severity", header[6].trim());
        }
        if (header.length == 8 && !header[7].isBlank()) {
            parseExtension(header[7], fields);
        }
        fields.putIfAbsent("message", text);
        ParseResult result = ParseResult.of(name(), 0.95, fields);
        result.setLogType("cef");
        return result;
    }

    private static void parseExtension(String extension, Map<String, Object> fields) {
        Matcher matcher = EXTENSION.matcher(extension);
        while (matcher.find() && fields.size() < 96) {
            String key = matcher.group(1);
            String value = unescape(matcher.group(2));
            if (value.isEmpty()) {
                continue;
            }
            String unified = SHORT_KEYS.get(key);
            if (unified != null) {
                // 短名映射优先保留，扩展原名仍留存便于溯源
                fields.putIfAbsent(unified, value);
                fields.putIfAbsent(key, value);
            } else {
                fields.putIfAbsent(key, value);
            }
        }
    }

    private static String unescape(String value) {
        return ParserSupport.stripQuotes(value.replace("\\=", "=").replace("\\\\", "\\"));
    }
}
