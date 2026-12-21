package com.audit.soar.action;

import com.fasterxml.jackson.databind.ObjectMapper;

import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** 剧本模板变量替换：${var} 占位符。JSON 模式对值做 JSON 字符串转义防注入；明文模式用于标题/通知内容。 */
public final class TemplateRenderer {

    private static final Pattern PLACEHOLDER = Pattern.compile("\\$\\{([A-Za-z][A-Za-z0-9_.]*)}");
    private static final ObjectMapper JSON = new ObjectMapper();

    private TemplateRenderer() {
    }

    /** JSON 模板替换：值按 JSON 字符串内容转义（模板本身应是完整 JSON，占位符位于引号内） */
    public static String renderJson(String template, Map<String, Object> vars) {
        if (template == null) {
            return null;
        }
        Matcher m = PLACEHOLDER.matcher(template);
        StringBuilder sb = new StringBuilder();
        while (m.find()) {
            String value = value(vars, m.group(1));
            m.appendReplacement(sb, Matcher.quoteReplacement(jsonEscape(value)));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    /** 明文模板替换（标题、通知内容、URL 路径等） */
    public static String renderPlain(String template, Map<String, Object> vars) {
        if (template == null) {
            return null;
        }
        Matcher m = PLACEHOLDER.matcher(template);
        StringBuilder sb = new StringBuilder();
        while (m.find()) {
            m.appendReplacement(sb, Matcher.quoteReplacement(value(vars, m.group(1))));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    public static String value(Map<String, Object> vars, String name) {
        if (vars == null) {
            return "";
        }
        if (vars.containsKey(name)) {
            Object v = vars.get(name);
            return v == null ? "" : String.valueOf(v);
        }
        if (!name.contains(".")) {
            return "";
        }
        Object cur = vars;
        for (String part : name.split("\\.")) {
            if (!(cur instanceof Map<?, ?> map)) {
                return "";
            }
            cur = map.get(part);
        }
        return cur == null ? "" : String.valueOf(cur);
    }

    public static String jsonEscape(String s) {
        if (s == null || s.isEmpty()) {
            return "";
        }
        try {
            String quoted = JSON.writeValueAsString(s);
            return quoted.substring(1, quoted.length() - 1);
        } catch (Exception e) {
            return s.replace("\\", "\\\\").replace("\"", "\\\"");
        }
    }

    public static String limit(String s, int max) {
        if (s == null) {
            return "";
        }
        return s.length() > max ? s.substring(0, max) : s;
    }

    public static Map<String, Object> parseMap(String json) {
        if (json == null || json.isBlank()) {
            return Map.of();
        }
        try {
            return JSON.readValue(json, new com.fasterxml.jackson.core.type.TypeReference<Map<String, Object>>() {
            });
        } catch (Exception e) {
            return Map.of();
        }
    }
}
