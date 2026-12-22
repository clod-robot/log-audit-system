package com.audit.search.pipe;

import java.util.LinkedHashMap;
import java.util.Map;

/** 两个引擎行结果归一化：数值统一为 Double，聚合键统一为字符串，避免 MySQL/ES 类型差异外泄。 */
final class PipeRows {

    private PipeRows() {
    }

    static Map<String, Object> normalizeScan(Map<String, Object> row) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (Map.Entry<String, Object> e : row.entrySet()) {
            Object v = e.getValue();
            if (PipeFieldCatalog.isNumeric(e.getKey()) && v instanceof Number n) {
                v = n.doubleValue();
            }
            m.put(e.getKey(), v);
        }
        return m;
    }

    static Map<String, Object> normalizeAggregate(Object key, Object cnt, Object metric) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("field", key == null ? "" : String.valueOf(key));
        m.put("count", cnt instanceof Number n ? n.longValue() : 0L);
        m.put("metric", metric instanceof Number n ? n.doubleValue() : null);
        return m;
    }
}
