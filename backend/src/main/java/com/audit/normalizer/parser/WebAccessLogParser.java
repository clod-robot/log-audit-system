package com.audit.normalizer.parser;

import com.audit.normalizer.model.ParseContext;
import com.audit.normalizer.model.ParseResult;
import com.audit.normalizer.spi.LogParser;

import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 【策略】Web 服务器访问日志（Nginx / Apache combined & common）
 *
 * <pre>
 *   10.0.0.8 - admin [21/Nov/2026:10:00:00 +0800] "GET /api/login HTTP/1.1" 200 1234 "-" "Mozilla/5.0"
 * </pre>
 */
public final class WebAccessLogParser implements LogParser {

    private static final Pattern COMBINED = Pattern.compile(
            "^(?:\\S+\\s+)?(\\S+) (\\S+) (\\S+) \\[([^\\]]+)] \"([A-Z]+) ([^\"]*?)(?: (HTTP/[\\d.]+))?\" (\\d{3}) (\\S+)(?: \"([^\"]*)\" \"([^\"]*)\")?");
    private static final DateTimeFormatter APACHE_TIME =
            DateTimeFormatter.ofPattern("dd/MMM/yyyy:HH:mm:ss Z", Locale.ENGLISH);

    @Override
    public String name() {
        return "web-access";
    }

    @Override
    public int order() {
        return 34;
    }

    @Override
    public double score(ParseContext context) {
        String text = context.getTrimmed();
        if (text.length() < 30 || text.length() > 8192
                || text.charAt(0) == '{' || text.charAt(0) == '<') {
            return 0;
        }
        // 廉价前置判定：必须同时出现 [时间] 与引号请求行，避免对普通文本跑复杂正则
        if (text.indexOf('[') < 0 || text.indexOf(']') < 0 || text.indexOf('"') < 0) {
            return 0;
        }
        Matcher m = COMBINED.matcher(text);
        if (!m.find()) {
            return 0;
        }
        // 要求时间片段符合 Apache 格式，避免把普通带引号文本误判为访问日志
        try {
            OffsetDateTime.parse(m.group(4), APACHE_TIME);
            return 0.92;
        } catch (Exception e) {
            return 0;
        }
    }

    @Override
    public ParseResult parse(ParseContext context) {
        String text = context.getTrimmed();
        Matcher m = COMBINED.matcher(text);
        if (!m.find()) {
            return null;
        }
        Map<String, Object> fields = new LinkedHashMap<>();
        fields.put("source_ip", dashToNull(m.group(1)));
        fields.put("user_name", dashToNull(m.group(3)));
        try {
            fields.put("log_time", OffsetDateTime.parse(m.group(4), APACHE_TIME)
                    .atZoneSameInstant(ZoneId.systemDefault()).toLocalDateTime());
        } catch (Exception ignore) {
            // 时间解析失败不影响其余字段
        }
        fields.put("http_method", m.group(5));
        String target = m.group(6) == null ? "" : m.group(6).trim();
        int query = target.indexOf('?');
        if (query >= 0) {
            fields.put("url", target);
            fields.put("uri_path", target.substring(0, query));
            fields.put("uri_query", target.substring(query + 1));
        } else {
            fields.put("uri_path", target);
        }
        fields.put("http_version", m.group(7));
        fields.put("http_status", ParserSupport.intOrNull(m.group(8)));
        fields.put("response_body_size", ParserSupport.intOrNull(m.group(9)));
        fields.put("http_referer", dashToNull(m.group(10)));
        fields.put("http_user_agent", dashToNull(m.group(11)));
        fields.put("event_name", m.group(5) + " " + target);
        fields.put("event_category", "Web访问");
        fields.put("message", text);
        fields.put("raw_message", text);
        ParseResult result = ParseResult.of(name(), 0.9, fields);
        result.setLogType("web");
        return result;
    }

    private static String dashToNull(String value) {
        return value == null || "-".equals(value.trim()) ? null : value.trim();
    }
}
