package com.audit.search.pipe;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * 管道字段白名单：Java 字段名 → MySQL 列名 / ES 字段名 / 类型。
 *
 * <p>SQL 里出现的列名全部来自这里，且由 Mapper XML 的 {@code <choose>} 固定映射，
 * 用户输入的字段名只用于匹配白名单，不会以 ${} 拼进 SQL；ES 侧同样只使用这里的字段名构造 DSL。</p>
 */
public final class PipeFieldCatalog {

    public record Field(String name, String column, String esField, String type) {
        public boolean numeric() {
            return "number".equals(type);
        }
    }

    private static final Map<String, Field> FIELDS = new LinkedHashMap<>();

    static {
        add("logType", "log_type", "logType", "string");
        add("sourceIp", "source_ip", "sourceIp", "string");
        add("destIp", "dest_ip", "destIp", "string");
        add("userName", "user_name", "userName", "string");
        add("hostName", "host_name", "hostName", "string");
        add("eventCategory", "event_category", "eventCategory", "string");
        add("eventName", "event_name", "eventName", "string");
        add("threatLevel", "threat_level", "threatLevel", "number");
        add("riskScore", "risk_score", "riskScore", "number");
        add("parseStatus", "parse_status", "parseStatus", "string");
        add("vendor", "vendor", "vendor", "string");
        add("product", "product", "product", "string");
        add("protocol", "protocol", "protocol", "string");
        add("logTime", "log_time", "logTime", "date");
    }

    private static void add(String name, String column, String esField, String type) {
        FIELDS.put(name, new Field(name, column, esField, type));
    }

    public static Set<String> names() {
        return FIELDS.keySet();
    }

    public static Field get(String name) {
        if (name == null) {
            throw new IllegalArgumentException("缺少字段名");
        }
        Field f = FIELDS.get(name.trim());
        if (f == null) {
            throw new IllegalArgumentException("不支持的字段: " + name + "（允许: " + FIELDS.keySet() + "）");
        }
        return f;
    }

    public static boolean isNumeric(String name) {
        Field f = name == null ? null : FIELDS.get(name.trim());
        return f != null && f.numeric();
    }

    /** 校验条件值：超长/空值直接拒绝，避免构造大范围扫描 */
    public static String value(String raw, String field) {
        if (raw == null || raw.isBlank()) {
            throw new IllegalArgumentException("字段 " + field + " 的过滤值不能为空");
        }
        String v = raw.trim();
        if (v.length() > 200) {
            throw new IllegalArgumentException("字段 " + field + " 的过滤值过长（上限 200 字符）");
        }
        if (isNumeric(field)) {
            try {
                Double.parseDouble(v);
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("字段 " + field + " 需要数值，收到: " + v);
            }
        }
        return v;
    }

    private PipeFieldCatalog() {
    }
}
