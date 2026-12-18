package com.audit.normalizer.parser;

import com.audit.normalizer.model.ParseContext;
import com.audit.normalizer.model.ParseResult;
import com.audit.normalizer.spi.LogParser;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 一级解析：JSON / JSON Array（HTTP 推送、云日志、Agent 上报）
 */
public final class JsonLogParser implements LogParser {

    @Override
    public String name() {
        return "json";
    }

    @Override
    public int order() {
        return 10;
    }

    @Override
    public double score(ParseContext context) {
        String text = context.getTrimmed();
        if (text.length() < 2) {
            return 0;
        }
        char first = text.charAt(0);
        char last = text.charAt(text.length() - 1);
        if (first == '{' && last == '}') {
            return 0.99;
        }
        if (first == '[' && last == ']') {
            return 0.92;
        }
        return 0;
    }

    @Override
    @SuppressWarnings("unchecked")
    public ParseResult parse(ParseContext context) {
        try {
            Object value = ParserSupport.JSON.readValue(context.getTrimmed(), Object.class);
            Map<String, Object> fields = null;
            if (value instanceof Map<?, ?> map) {
                fields = stringKeyMap((Map<Object, Object>) map);
            } else if (value instanceof List<?> list) {
                for (Object item : list) {
                    if (item instanceof Map<?, ?> map) {
                        fields = stringKeyMap((Map<Object, Object>) map);
                        break;
                    }
                }
            }
            if (fields == null || fields.isEmpty()) {
                return null;
            }
            return ParseResult.of(name(), 0.96, fields);
        } catch (Exception e) {
            return null;
        }
    }

    private static Map<String, Object> stringKeyMap(Map<Object, Object> source) {
        Map<String, Object> result = new LinkedHashMap<>(source.size() * 2);
        flatten(result, source, 0, "");
        return result;
    }

    /**
     * 嵌套对象摊平：云审计日志（AWS CloudTrail / 阿里云 ActionTrail / Azure / GCP）
     * 的字段普遍嵌套 1~2 层，原实现直接 String.valueOf 会丢掉可检索维度。
     * 这里按「叶子键优先」摊平，便于维度字典归一（如 userIdentity.userName -> userName）。
     */
    private static void flatten(Map<String, Object> out, Map<?, ?> source, int depth, String prefix) {
        if (depth > 2 || source == null) {
            return;
        }
        for (Map.Entry<?, ?> entry : source.entrySet()) {
            String key = String.valueOf(entry.getKey());
            Object value = entry.getValue();
            if (value instanceof Map<?, ?> nested) {
                // 第一层嵌套用叶子键，深层嵌套保留父级前缀避免同名覆盖
                String childPrefix = depth == 0 ? "" : prefix + key + "_";
                flatten(out, nested, depth + 1, childPrefix);
            } else if (value instanceof List<?> list) {
                // 列表保留为字符串，同时把简单元素拼接为可读值
                out.putIfAbsent(key, joinList(list));
            } else {
                out.putIfAbsent(key, value);
            }
        }
    }

    private static String joinList(List<?> list) {
        if (list.isEmpty()) {
            return "";
        }
        boolean scalar = true;
        for (Object item : list) {
            if (item instanceof Map || item instanceof List) {
                scalar = false;
                break;
            }
        }
        if (!scalar) {
            return String.valueOf(list);
        }
        StringBuilder sb = new StringBuilder();
        for (Object item : list) {
            if (sb.length() > 0) {
                sb.append(',');
            }
            sb.append(item);
            if (sb.length() > 1024) {
                break;
            }
        }
        return sb.toString();
    }
}
