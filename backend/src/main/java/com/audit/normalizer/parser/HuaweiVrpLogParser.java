package com.audit.normalizer.parser;

import com.audit.normalizer.model.ParseContext;
import com.audit.normalizer.model.ParseResult;
import com.audit.normalizer.spi.LogParser;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.time.format.DateTimeFormatter;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 华为 / H3C（VRP、Comware）设备日志解析器。
 *
 * <p>典型格式：
 * <pre>
 * &lt;189&gt;Nov 27 2026 21:13:17 F89922A481900566 MPU0 %WIRELESS-AP_STATE_NW_MON_EX-5:AP ...
 * &lt;189&gt;2019-05-14 15:23:10 HUAWEI %%01SSH/4/SSH_FAIL(l):Failed to login...
 * </pre>
 * 提取：主机名、槽位、模块令牌（事件名）、严重级别（映射威胁等级）、设备时间戳，
 * 并对冒号后的正文做 key=value 补充抽取。</p>
 */
public final class HuaweiVrpLogParser implements LogParser {

    /** PRI 头 + 华为/H3C 模块令牌（% 或 %% 开头） */
    private static final Pattern HEAD = Pattern.compile(
            "^<(\\d{1,3})>([A-Z][a-z]{2}\\s+\\d{1,2}\\s+\\d{4}\\s+\\d{2}:\\d{2}:\\d{2}"
                    + "|[A-Z][a-z]{2}\\s+\\d{1,2}\\s+\\d{2}:\\d{2}:\\d{2}\\s+\\d{4}"
                    + "|\\d{4}-\\d{2}-\\d{2}\\s+\\d{2}:\\d{2}:\\d{2})"
                    + "\\s+(\\S+?)\\s+(?:\\S{1,12}\\s+)?(%%?[A-Za-z0-9_.]+[-/][A-Za-z0-9_.]+[-/]?[A-Za-z0-9_.]*?)(?:\\((\\w+)\\))?\\s*[:：]\\s*(.*)$",
            Pattern.DOTALL);

    /** 正文 key=value 抽取（与引擎 KV 语义一致） */
    private static final Pattern KV = Pattern.compile(
            "([A-Za-z_][A-Za-z0-9_.-]{0,31})\\s*[=:]\\s*(\"[^\"]{0,200}\"|[^\\s,;&|]{1,200})");

    private static final Pattern IPV4 = Pattern.compile("\\b(\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3})\\b");

    @Override
    public String name() {
        return "huawei-vrp";
    }

    @Override
    public int order() {
        return 32;
    }

    @Override
    public double score(ParseContext context) {
        String text = context.getTrimmed();
        Matcher m = HEAD.matcher(text);
        if (!m.find()) {
            return 0;
        }
        // 模块令牌必须以 % 开头（华为/H3C 特征），纯 %% 01XXX/4/xxx 或 %XXX-YYY 均可
        String token = m.group(4);
        if (token != null && (token.startsWith("%%") || token.startsWith("%"))) {
            return 0.92;
        }
        return 0;
    }

    @Override
    public ParseResult parse(ParseContext context) {
        String text = context.getTrimmed();
        Matcher m = HEAD.matcher(text);
        if (!m.find()) {
            return null;
        }
        Map<String, Object> fields = new LinkedHashMap<>();
        fields.put("raw_message", text);

        LocalDateTime deviceTime = parseDeviceTime(m.group(2));
        if (deviceTime != null) {
            fields.put("log_time", deviceTime);
        }
        fields.put("host_name", m.group(3));
        if (m.group(5) != null && !m.group(5).isBlank()) {
            fields.put("device_slot", m.group(5));
        }
        String module = m.group(4);
        fields.put("event_name", module);
        fields.put("event_category", categoryOf(module));
        fields.put("vendor_vendor_hint", module.startsWith("%%") ? "Huawei" : "H3C/Huawei");
        fields.put("syslog_severity", severityOf(m.group(1)));

        int vrSeverity = moduleSeverity(module);
        if (vrSeverity >= 0) {
            fields.put("threat_level", mapThreat(vrSeverity));
        }
        String content = m.group(6) != null ? m.group(6).trim() : "";
        fields.put("message", content);

        // 正文 key=value 补充抽取（IP、账号、接口等）
        int kvCount = 0;
        Matcher kv = KV.matcher(content);
        while (kv.find() && kvCount < 24) {
            String key = kv.group(1);
            if (!fields.containsKey(key)) {
                String value = kv.group(2);
                if (value != null && value.length() >= 2 && value.charAt(0) == '"'
                        && value.charAt(value.length() - 1) == '"') {
                    value = value.substring(1, value.length() - 1);
                }
                fields.put(key, value);
                kvCount++;
            }
        }
        // 正文首个 IP 归为目的 IP（设备日志正文里的地址多为对端/操作对象）
        Matcher ip = IPV4.matcher(content);
        if (ip.find()) {
            fields.putIfAbsent("dest_ip", ip.group(1));
        }

        ParseResult result = ParseResult.of(name(), 0.92, fields);
        result.setLogType("syslog");
        return result;
    }

    /** 解析设备时间戳（三种形态：MMM d yyyy HH:mm:ss / MMM d HH:mm:ss yyyy / yyyy-MM-dd HH:mm:ss） */
    private static LocalDateTime parseDeviceTime(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        // 设备日志常用单空格/多空格（个位数日期补空格），先归一化空白
        String v = value.trim().replaceAll("\\s+", " ");
        try {
            // MMM d yyyy HH:mm:ss（华为 VRP 年份居中形态）
            return LocalDateTime.parse(v,
                    DateTimeFormatter.ofPattern("MMM d yyyy HH:mm:ss", Locale.ENGLISH));
        } catch (Exception ignore) {
            // 继续尝试其他形态
        }
        try {
            // MMM d HH:mm:ss yyyy（H3C 年份居尾形态）
            return LocalDateTime.parse(v,
                    DateTimeFormatter.ofPattern("MMM d HH:mm:ss yyyy", Locale.ENGLISH));
        } catch (Exception ignore) {
            // 继续尝试其他形态
        }
        try {
            return LocalDateTime.parse(v.replace(' ', 'T'));
        } catch (Exception ignore) {
            // 时间形态异常时交由引擎兜底取采集时间
        }
        return null;
    }

    /** 模块令牌末段 severity（0-7），取不到返回 -1 */
    private static int moduleSeverity(String module) {
        if (module == null) {
            return -1;
        }
        // H3C 风格 %XXX-YYY-5 或华为 %%01XXX/4/xxx
        String tail = module.substring(module.lastIndexOf('-') + 1);
        int h3c = severityDigit(tail);
        if (h3c >= 0) {
            return h3c;
        }
        String[] segs = module.split("/");
        for (int i = segs.length - 2; i >= 0; i--) {
            int v = severityDigit(segs[i]);
            if (v >= 0) {
                return v;
            }
        }
        return -1;
    }

    private static int severityDigit(String value) {
        if (value == null || value.isEmpty() || value.length() > 2) {
            return -1;
        }
        for (int i = 0; i < value.length(); i++) {
            if (!Character.isDigit(value.charAt(i))) {
                return -1;
            }
        }
        try {
            int v = Integer.parseInt(value);
            return v >= 0 && v <= 7 ? v : -1;
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    /** VRP severity 0-7 → 平台威胁等级 1-5 */
    private static int mapThreat(int severity) {
        return switch (severity) {
            case 0, 1, 2 -> 5;   // 紧急/告警/临界 → 严重
            case 3 -> 4;         // 错误 → 高危
            case 4 -> 3;         // 警告 → 中危
            case 5 -> 2;         // 通知 → 低危
            default -> 1;        // 信息/调试 → 信息
        };
    }

    /** PRI severity（RFC3164）→ 平台威胁等级 */
    private static int severityOf(String pri) {
        try {
            int p = Integer.parseInt(pri);
            int s = p % 8;
            if (s <= 2) return 5;
            if (s == 3) return 4;
            if (s == 4) return 3;
            if (s == 5) return 2;
            return 1;
        } catch (NumberFormatException e) {
            return 1;
        }
    }

    /** 模块前缀 → 事件分类 */
    private static String categoryOf(String module) {
        String upper = module == null ? "" : module.toUpperCase(Locale.ROOT);
        if (upper.contains("WIRELESS") || upper.contains("WLAN") || upper.contains("L2") || upper.contains("IFNET")) {
            return "网络设备";
        }
        if (upper.contains("SSH") || upper.contains("LOGIN") || upper.contains("AAA") || upper.contains("AUTH")) {
            return "认证访问";
        }
        if (upper.contains("SEC") || upper.contains("ATTACK") || upper.contains("FIREWALL")) {
            return "安全防护";
        }
        if (upper.contains("SYS") || upper.contains("SHELL") || upper.contains("CONFIG")) {
            return "系统运维";
        }
        return "设备日志";
    }
}
