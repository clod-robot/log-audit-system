package com.audit.normalizer.parser;

import com.audit.normalizer.model.ParseContext;
import com.audit.normalizer.model.ParseResult;
import com.audit.normalizer.spi.LogParser;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * 【策略】IIS W3C 扩展日志（默认字段顺序）
 *
 * <pre>
 *   2026-11-21 10:00:00 10.0.0.9 GET /index.html - 80 - 10.0.0.8 Mozilla/5.0 - 200 0 0 15
 * </pre>
 *
 * <p>逐行日志没有 #Fields 头，只能按 IIS 默认字段序解析；为避免误判，
 * 仅在「日期时间 + IP + 合法方法 + 3 位状态码」同时成立时才接受。</p>
 */
public final class IisW3cLogParser implements LogParser {

    private static final Pattern METHOD = Pattern.compile(
            "^(GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH|TRACE|CONNECT)$");
    private static final Pattern STATUS = Pattern.compile("^\\d{3}$");
    private static final Pattern IPV4 = Pattern.compile("^\\d{1,3}(?:\\.\\d{1,3}){3}$|^-$");
    private static final DateTimeFormatter DATE_TIME = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    @Override
    public String name() {
        return "iis-w3c";
    }

    @Override
    public int order() {
        return 35;
    }

    @Override
    public double score(ParseContext context) {
        String text = context.getTrimmed();
        if (text.length() < 40 || text.length() > 16384
                || text.charAt(0) < '0' || text.charAt(0) > '9') {
            return 0;
        }
        // 廉价前置判定：日期/时间分隔符 + 方法关键字，避免对每条数字开头的日志都做 split 分配
        if (!(text.charAt(4) == '-' && text.charAt(7) == '-' && text.charAt(10) == ' ' && text.charAt(13) == ':')) {
            return 0;
        }
        int serverIpEnd = text.indexOf(' ', 20);
        int methodStart = serverIpEnd + 1;
        int methodEnd = serverIpEnd < 0 ? -1 : text.indexOf(' ', methodStart);
        if (methodEnd < 0 || !METHOD.matcher(text.substring(methodStart, methodEnd)).matches()) {
            return 0;
        }
        String[] tokens = split(text);
        // 严格校验通过才给高优先级：IIS 行同样带标准时间前缀，通用 Syslog 解析器会误判，
        // 因此这里必须高于 Syslog 的预判分才能成为主解析器
        return valid(tokens) ? 0.86 : 0;
    }

    @Override
    public ParseResult parse(ParseContext context) {
        String text = context.getTrimmed();
        String[] t = split(text);
        if (!valid(t)) {
            return null;
        }
        Map<String, Object> fields = new LinkedHashMap<>();
        fields.put("server_ip", t[2]);
        fields.put("http_method", t[3]);
        fields.put("uri_path", dashToNull(t[4]));
        fields.put("uri_query", dashToNull(t[5]));
        fields.put("server_port", ParserSupport.intOrNull(t[6]));
        fields.put("user_name", dashToNull(t[7]));
        fields.put("source_ip", dashToNull(t[8]));
        if (t.length > 9) {
            fields.put("http_user_agent", dashToNull(t[9]));
        }
        if (t.length > 10) {
            fields.put("http_referer", dashToNull(t[10]));
        }
        fields.put("http_status", ParserSupport.intOrNull(t[11]));
        try {
            fields.put("log_time", LocalDateTime.parse(t[0] + " " + t[1], DATE_TIME));
        } catch (Exception ignore) {
            // 时间非法不影响其余字段
        }
        fields.put("event_name", t[3] + " " + t[4]);
        fields.put("event_category", "Web访问");
        fields.put("message", text);
        fields.put("raw_message", text);
        ParseResult result = ParseResult.of(name(), 0.85, fields);
        result.setLogType("web");
        return result;
    }

    private static String[] split(String text) {
        return text.split("\\s+");
    }

    private static boolean valid(String[] t) {
        return t.length >= 12
                && t[0].length() == 10 && t[0].charAt(4) == '-' && t[0].charAt(7) == '-'
                && t[1].length() == 8 && t[1].charAt(2) == ':'
                && IPV4.matcher(t[2]).matches()
                && METHOD.matcher(t[3]).matches()
                && IPV4.matcher(t[8]).matches()
                && STATUS.matcher(t[11]).matches();
    }

    private static String dashToNull(String value) {
        return value == null || "-".equals(value) ? null : value;
    }
}
