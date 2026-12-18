package com.audit.normalizer.parser;

import com.audit.normalizer.model.ParseContext;
import com.audit.normalizer.model.ParseResult;
import com.audit.normalizer.spi.LogParser;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 一级解析：LEEF（Log Event Extended Format，IBM QRadar 系标准）
 *
 * <p>LEEF 1.0：{@code LEEF:1.0|Vendor|Product|Version|EventID|<TAB>k=v<TAB>...}<br>
 * LEEF 2.0：{@code LEEF:2.0|Vendor|Product|Version|EventID|^|k=v^k=v}</p>
 */
public final class LeefLogParser implements LogParser {

    private static final Map<String, String> SHORT_KEYS = Map.ofEntries(
            Map.entry("src", "source_ip"),
            Map.entry("dst", "dest_ip"),
            Map.entry("spt", "source_port"),
            Map.entry("dpt", "dest_port"),
            Map.entry("srcPort", "source_port"),
            Map.entry("dstPort", "dest_port"),
            Map.entry("usrName", "user_name"),
            Map.entry("accountName", "user_name"),
            Map.entry("identSrc", "source_ip"),
            Map.entry("identHostName", "host_name"),
            Map.entry("sev", "threat_level"),
            Map.entry("cat", "event_category"),
            Map.entry("action", "action"),
            Map.entry("msg", "message"),
            Map.entry("proto", "protocol"),
            Map.entry("url", "url"),
            Map.entry("fileName", "file_name"),
            Map.entry("filePath", "file_path"),
            Map.entry("fileHash", "file_md5")
    );

    @Override
    public String name() {
        return "leef";
    }

    @Override
    public int order() {
        return 25;
    }

    @Override
    public double score(ParseContext context) {
        return context.getTrimmed().regionMatches(true, 0, "LEEF:", 0, 5) ? 0.98 : 0;
    }

    @Override
    public ParseResult parse(ParseContext context) {
        String text = context.getTrimmed();
        String[] parts = text.split("\\|", 7);
        if (parts.length < 5) {
            return null;
        }
        Map<String, Object> fields = new LinkedHashMap<>();
        fields.put("vendor", parts[1].trim());
        fields.put("product", parts[2].trim());
        fields.put("device_version", parts[3].trim());
        fields.put("event_id", parts[4].trim());

        char delimiter = '\t';
        String extension;
        if (parts.length >= 7) {
            String delimiterPart = parts[5];
            if (!delimiterPart.isEmpty()) {
                delimiter = delimiterPart.charAt(0);
            }
            extension = parts[6];
        } else {
            extension = parts.length == 6 ? parts[5] : "";
        }
        if (extension.startsWith("\t")) {
            extension = extension.substring(1);
        }
        if (!extension.isBlank()) {
            for (String segment : extension.split(java.util.regex.Pattern.quote(String.valueOf(delimiter)))) {
                int eq = segment.indexOf('=');
                if (eq <= 0) {
                    continue;
                }
                String key = segment.substring(0, eq).trim();
                String value = ParserSupport.stripQuotes(segment.substring(eq + 1).trim());
                if (key.isEmpty() || value.isEmpty()) {
                    continue;
                }
                String unified = SHORT_KEYS.get(key);
                if (unified != null) {
                    fields.putIfAbsent(unified, value);
                }
                fields.putIfAbsent(key, value);
                if (fields.size() >= 96) {
                    break;
                }
            }
        }
        fields.putIfAbsent("message", text);
        ParseResult result = ParseResult.of(name(), 0.93, fields);
        result.setLogType("leef");
        return result;
    }
}
