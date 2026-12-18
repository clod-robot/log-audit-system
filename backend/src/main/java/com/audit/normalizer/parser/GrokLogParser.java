package com.audit.normalizer.parser;

import com.audit.normalizer.model.ParseContext;
import com.audit.normalizer.model.ParseResult;
import com.audit.normalizer.spi.LogParser;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 三级解析：内置 Grok 模式（命名正则）
 *
 * <p>覆盖最常见的系统/中间件日志：sshd、Nginx/Apache、iptables、sudo、MySQL、Windows 事件、
 * PostgreSQL。每条正则用命名分组直接产出统一字段，比纯 DP 模板更精确。</p>
 */
public final class GrokLogParser implements LogParser {

    private record Grok(String id, Pattern pattern, String logType, String[] fields) {
    }

    private static final List<Grok> PATTERNS = List.of(
            new Grok("sshd", Pattern.compile(
                    "(?:Failed|Accepted) (?:password|publickey) for (?:invalid user )?(?<userName>\\S+) "
                            + "from (?<sourceIp>\\S+) port (?<sourcePort>\\d+)"),
                    "syslog", new String[]{"userName", "sourceIp", "sourcePort"}),
            new Grok("nginx-access", Pattern.compile(
                    "^(?<sourceIp>\\d{1,3}(?:\\.\\d{1,3}){3}) \\S+ \\S+ \\[(?<logTime>[^\\]]+)\\] "
                            + "\"(?<httpMethod>[A-Z]+) (?<url>\\S+)[^\"]*\" (?<httpStatus>\\d{3}) "
                            + "(?<responseBodySize>\\d+|-)"),
                    "http", new String[]{"sourceIp", "logTime", "httpMethod", "url",
                    "httpStatus", "responseBodySize"}),
            new Grok("apache-error", Pattern.compile(
                    "^\\[(?<logTime>[^\\]]+)\\] \\[[a-z]+(?::\\w+)?\\] "
                            + "\\[client (?<sourceIp>[^\\]]+)\\] (?<message>.*)"),
                    "http", new String[]{"logTime", "sourceIp", "message"}),
            new Grok("iptables", Pattern.compile(
                    "IN=(?<sourceInterface>\\S*) OUT=(?<destInterface>\\S*) MAC=(?<sourceMac>\\S*) "
                            + "SRC=(?<sourceIp>\\S*) DST=(?<destIp>\\S+).*?PROTO=(?<protocol>\\S+) "
                            + "SPT=(?<sourcePort>\\d+) DPT=(?<destPort>\\d+)"),
                    "firewall", new String[]{"sourceInterface", "destInterface", "sourceMac",
                    "sourceIp", "destIp", "protocol", "sourcePort", "destPort"}),
            new Grok("sudo", Pattern.compile(
                    "^(?<userName>\\S+) : .*?COMMAND=(?<commandLine>.*)$"),
                    "syslog", new String[]{"userName", "commandLine"}),
            new Grok("mysql-auth", Pattern.compile(
                    "Access denied for user '(?<userName>[^']+)'@'(?<sourceIp>[^']+)'"),
                    "database", new String[]{"userName", "sourceIp"}),
            new Grok("windows-event", Pattern.compile(
                    "EventID[=: ](?<eventId>\\d+)(?:.*?Account Name:\\s*(?<userName>\\S+))?"),
                    "windows", new String[]{"eventId", "userName"}),
            new Grok("postgres", Pattern.compile(
                    "\\[(?<processId>\\d+)\\]: (?<logLevel>LOG|ERROR|FATAL|WARNING|NOTICE):\\s+(?<message>.*)"),
                    "database", new String[]{"processId", "logLevel", "message"})
    );

    @Override
    public String name() {
        return "grok";
    }

    @Override
    public int order() {
        return 40;
    }

    @Override
    public double score(ParseContext context) {
        String text = context.getTrimmed();
        for (Grok grok : PATTERNS) {
            if (grok.pattern().matcher(text).find()) {
                return 0.68;
            }
        }
        return 0;
    }

    @Override
    public ParseResult parse(ParseContext context) {
        String text = context.getTrimmed();
        for (Grok grok : PATTERNS) {
            Matcher matcher = grok.pattern().matcher(text);
            if (!matcher.find()) {
                continue;
            }
            Map<String, Object> fields = new LinkedHashMap<>();
            for (String field : grok.fields()) {
                String value;
                try {
                    value = matcher.group(field);
                } catch (IllegalArgumentException e) {
                    continue;
                }
                if (value != null && !value.isBlank()) {
                    fields.put(field, value.trim());
                }
            }
            if (fields.isEmpty()) {
                continue;
            }
            fields.putIfAbsent("message", text);
            enrich(grok.id(), text, fields);
            ParseResult result = ParseResult.of("grok-" + grok.id(), 0.85, fields);
            result.setLogType(grok.logType());
            return result;
        }
        return null;
    }

    private static void enrich(String grokId, String text, Map<String, Object> fields) {
        String lower = text.toLowerCase(Locale.ROOT);
        switch (grokId) {
            case "sshd" -> {
                boolean success = lower.contains("accepted");
                fields.put("event_name", success ? "ssh_login_success" : "ssh_login_failure");
                fields.put("event_category", "authentication");
                fields.put("threat_level", success ? 2 : 3);
            }
            case "mysql-auth" -> {
                fields.put("event_name", "db_access_denied");
                fields.put("event_category", "authentication");
                fields.put("threat_level", 3);
            }
            case "sudo" -> {
                fields.put("event_name", "privileged_command");
                fields.put("event_category", "operation");
            }
            case "iptables" -> {
                fields.put("event_name", "firewall_packet");
                fields.put("event_category", "network");
            }
            case "nginx-access", "apache-error" -> fields.put("event_category", "web_access");
            case "windows-event" -> fields.put("event_category", "windows_event");
            default -> {
            }
        }
    }
}
