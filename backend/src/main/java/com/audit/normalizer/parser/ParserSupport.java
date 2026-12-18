package com.audit.normalizer.parser;

import com.fasterxml.jackson.databind.ObjectMapper;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 解析器公共工具（包内复用，避免各解析器重复实现基础转换）。
 */
final class ParserSupport {

    static final ObjectMapper JSON = new ObjectMapper();

    private ParserSupport() {
    }

    /** 按 k1,v1,k2,v2... 构建有序字段表，自动跳过空值 */
    static Map<String, Object> fields(Object... kv) {
        Map<String, Object> map = new LinkedHashMap<>();
        if (kv == null) {
            return map;
        }
        for (int i = 0; i + 1 < kv.length; i += 2) {
            String key = String.valueOf(kv[i]);
            Object value = kv[i + 1];
            if (value == null) {
                continue;
            }
            if (value instanceof String s && s.isBlank()) {
                continue;
            }
            map.put(key, value);
        }
        return map;
    }

    static String str(Object value) {
        if (value == null) {
            return null;
        }
        String s = String.valueOf(value).trim();
        return s.isEmpty() ? null : s;
    }

    static Integer intOrNull(Object value) {
        if (value == null) {
            return null;
        }
        if (value instanceof Number n) {
            return n.intValue();
        }
        try {
            return Integer.valueOf(String.valueOf(value).trim());
        } catch (NumberFormatException e) {
            return null;
        }
    }

    static String stripQuotes(String value) {
        if (value == null || value.length() < 2) {
            return value;
        }
        char first = value.charAt(0);
        if ((first == '"' || first == '\'') && value.charAt(value.length() - 1) == first) {
            return value.substring(1, value.length() - 1);
        }
        return value;
    }

    /** CEF/LEEF 严重度 0~10 映射到系统 1~5 级 */
    static Integer severityToThreat(String severityText) {
        Integer value = intOrNull(severityText);
        if (value == null) {
            return null;
        }
        if (value <= 3) {
            return 1;
        }
        if (value <= 5) {
            return 2;
        }
        if (value <= 7) {
            return 3;
        }
        if (value <= 9) {
            return 4;
        }
        return 5;
    }
}
