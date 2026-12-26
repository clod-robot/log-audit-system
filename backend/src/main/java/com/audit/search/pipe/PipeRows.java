package com.audit.search.pipe;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.Map;

/** 两个引擎行结果归一化：数值统一为 Double，聚合键统一为字符串，避免 MySQL/ES 类型差异外泄。 */
final class PipeRows {

    private PipeRows() {
    }

    /**
     * 可携带截断标记的结果列表（ES 聚合桶预算超限时置位），
     * 避免改动 {@link PipeExecutor} 接口签名，且每次调用独立、线程安全。
     */
    static final class RowList extends ArrayList<Map<String, Object>> {
        private boolean truncated;

        RowList() {
        }

        RowList(int initialCapacity) {
            super(initialCapacity);
        }

        boolean truncated() {
            return truncated;
        }

        void markTruncated() {
            this.truncated = true;
        }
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
