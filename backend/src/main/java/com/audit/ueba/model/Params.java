package com.audit.ueba.model;

import java.util.Map;

/** 模型参数读取工具（params_json 反序列化为 Map 后可能是 Integer/Long/Double/String）。 */
public final class Params {

    private Params() {
    }

    public static double num(Map<String, Object> p, String key, double def) {
        if (p == null) return def;
        Object v = p.get(key);
        if (v == null) return def;
        if (v instanceof Number n) return n.doubleValue();
        try {
            return Double.parseDouble(String.valueOf(v).trim());
        } catch (Exception e) {
            return def;
        }
    }

    public static int integer(Map<String, Object> p, String key, int def) {
        return (int) Math.round(num(p, key, def));
    }
}
