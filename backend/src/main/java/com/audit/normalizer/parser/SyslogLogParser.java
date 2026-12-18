package com.audit.normalizer.parser;

import com.audit.netty.SyslogDecoder;
import com.audit.netty.SyslogMessage;
import com.audit.normalizer.model.ParseContext;
import com.audit.normalizer.model.ParseResult;
import com.audit.normalizer.spi.LogParser;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 二级解析：Syslog（RFC5424 / RFC3164 / 厂商 ISO 时间戳前缀）
 *
 * <p>复用既有 {@link SyslogDecoder} 的协议解析能力，再交给维度字典归一。
 * 无 PRI 的普通文本不在此强认，交由 Grok / DP 模板解析，避免误判。</p>
 */
public final class SyslogLogParser implements LogParser {

    private static final Pattern PRI = Pattern.compile("^<\\d{1,3}>");
    /** 年份居中变体：<PRI>MMM d yyyy HH:mm:ss 主机名（华为等厂商常用，RFC3164 标准正则不识别） */
    private static final Pattern YEAR_MIDDLE = Pattern.compile(
            "^<\\d{1,3}>([A-Z][a-z]{2})\\s+(\\d{1,2})\\s+(\\d{4})\\s+(\\d{2}):(\\d{2}):(\\d{2})\\s+(\\S+)");
    private static final Pattern TIME_PREFIX = Pattern.compile(
            "^(?:\\d{4}-\\d{2}-\\d{2}[ T]\\d{2}:\\d{2}:\\d{2}|[A-Z][a-z]{2}\\s+\\d{1,2}\\s+\\d{2}:\\d{2}:\\d{2})");
    private static final Pattern IPV4 = Pattern.compile("\\d{1,3}(?:\\.\\d{1,3}){3}");

    @Override
    public String name() {
        return "syslog";
    }

    @Override
    public int order() {
        return 30;
    }

    @Override
    public double score(ParseContext context) {
        String text = context.getTrimmed();
        if (PRI.matcher(text).find()) {
            return 0.9;
        }
        // 带标准时间前缀：厂商私有 syslog 常见形态
        if (TIME_PREFIX.matcher(text).find()) {
            return 0.62;
        }
        // 兜底：含 IP 的文本仍交由既有解码器尝试抽取源 IP/账号（低权重，不抢占主解析器）
        return text.length() > 15 && IPV4.matcher(text).find() ? 0.3 : 0;
    }

    @Override
    public ParseResult parse(ParseContext context) {
        String text = context.getTrimmed();
        SyslogMessage message = SyslogDecoder.parse(text, context.getSourceIp());
        if (message == null) {
            return null;
        }
        Map<String, Object> fields = new LinkedHashMap<>();
        fields.put("message", message.getMessage() != null ? message.getMessage() : text);
        fields.put("raw_message", text);
        fields.put("log_time", message.getLogTime());
        fields.put("host_name", message.getHostName());
        // 年份居中变体兜底：该形态 RFC3164/RFC5424/ISO 均不识别，解码器会退化为
        // clientIp 主机名 + 当前时间，因此只要匹配到就直接覆盖为真实值
        Matcher ym = YEAR_MIDDLE.matcher(text);
        if (ym.find()) {
            try {
                fields.put("log_time", LocalDateTime.parse(
                        ym.group(1) + " " + ym.group(2) + " " + ym.group(3) + " " + ym.group(4),
                        DateTimeFormatter.ofPattern("MMM d yyyy HH:mm:ss", java.util.Locale.ENGLISH)));
            } catch (Exception ignore) {
                // 时间形态异常时保留解码器结果
            }
            if (message.getHostName() == null || message.getHostName().equals(context.getSourceIp())) {
                fields.put("host_name", ym.group(7));
            }
        }
        fields.put("source_ip", firstNonBlank(message.getSourceIp(), context.getSourceIp()));
        fields.put("dest_ip", message.getDestIp());
        fields.put("user_name", message.getUserName());
        fields.put("event_category", message.getEventCategory());
        fields.put("threat_level", message.getThreatLevel());
        fields.put("vendor", message.getVendor());
        fields.put("product", message.getProgram());
        fields.put("process_id", message.getProcessId());
        fields.put("facility", message.getFacility());
        fields.put("syslog_severity", message.getSeverity());
        fields.put("protocol", firstNonBlank(context.protocol(), message.getTransport()));

        boolean strong = PRI.matcher(text).find() || TIME_PREFIX.matcher(text).find();
        ParseResult result = ParseResult.of(name(), strong ? 0.9 : 0.35, fields);
        result.setLogType("syslog");
        return result;
    }

    private static String firstNonBlank(String... values) {
        for (String value : values) {
            if (value != null && !value.isBlank()) {
                return value;
            }
        }
        return null;
    }
}
