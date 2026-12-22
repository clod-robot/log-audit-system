package com.audit.search.pipe;

import java.util.List;
import java.util.Map;

/**
 * 类 SPL 管道语法的中间表示（AST）与执行结果。
 *
 * <p>支持的语法（最小子集）：</p>
 * <pre>
 * search &lt;字段&gt;&lt;op&gt;&lt;值&gt; ... | where &lt;字段&gt;&lt;op&gt;&lt;值&gt; ... |
 * stats count|sum|avg|min|max(&lt;字段&gt;) by &lt;字段&gt;[,字段...] |
 * sort &lt;字段&gt; [asc|desc] | top &lt;N&gt; by &lt;字段&gt; | head &lt;N&gt;
 * </pre>
 * <p>所有字段、操作符、聚合函数都经过白名单校验；值只作为参数传递，绝不拼接进 SQL/DSL。</p>
 */
public final class PipeModel {

    /** 规范化后的条件：op 取 eq/neq/gt/gte/lt/lte/like */
    public record Condition(String field, String op, String value) {
    }

    /** 单个聚合：func 取 count/sum/avg/min/max；count 时 field 可为空 */
    public record Agg(String func, String field) {
    }

    public record Sort(String field, boolean desc) {
    }

    public record Query(List<Condition> search, List<Condition> where, Agg agg,
                        List<String> groupBy, Sort sort, Integer top, Integer head, String topField) {
        /** 下推到两个引擎的全部过滤条件 */
        public List<Condition> allFilters() {
            java.util.List<Condition> all = new java.util.ArrayList<>(search.size() + where.size());
            all.addAll(search);
            all.addAll(where);
            return all;
        }
    }

    public record Result(String engine, String mode, List<Map<String, Object>> rows,
                         boolean truncated, long elapsedMs) {
    }

    private PipeModel() {
    }
}
