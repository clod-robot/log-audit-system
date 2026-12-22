package com.audit.search.pipe;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * 类 SPL 管道的手写解析器（无 SpEL / 脚本引擎 / 正则回溯风险）。
 *
 * <p>词法阶段把输入切成有限种 token（字段、操作符、值、逗号、括号、竖线），引号内的值整体读取；
 * 语法阶段只接受固定的 6 种管道段，任何未知指令立即拒绝。表达式长度、段数、条件数、head/top N、
 * 分组字段数全部有硬上限，防止 DoS。</p>
 */
public final class PipeParser {

    private static final Set<String> OPS = Set.of("=", "==", "!=", "<>", ">", ">=", "<", "<=", "like");
    private static final Set<String> FUNCS = Set.of("count", "sum", "avg", "min", "max");

    private final int maxLength;
    private final int maxStages;

    public PipeParser(int maxLength, int maxStages) {
        this.maxLength = maxLength > 0 ? maxLength : 4000;
        this.maxStages = maxStages > 0 ? maxStages : 8;
    }

    public PipeModel.Query parse(String text) {
        if (text == null || text.isBlank()) {
            throw new IllegalArgumentException("管道语句不能为空");
        }
        String src = text.trim();
        if (src.length() > maxLength) {
            throw new IllegalArgumentException("管道语句过长（上限 " + maxLength + " 字符）");
        }
        List<List<String>> stages = splitStages(src);
        if (stages.isEmpty() || stages.size() > maxStages) {
            throw new IllegalArgumentException("管道段数超限（上限 " + maxStages + "）");
        }
        List<PipeModel.Condition> search = List.of();
        List<PipeModel.Condition> where = List.of();
        PipeModel.Agg agg = null;
        List<String> groupBy = List.of();
        PipeModel.Sort sort = null;
        Integer top = null;
        String topField = null;
        Integer head = null;

        for (int s = 0; s < stages.size(); s++) {
            List<String> t = stages.get(s);
            String kind = t.get(0).toLowerCase(Locale.ROOT);
            switch (kind) {
                case "search" -> {
                    if (s != 0) throw new IllegalArgumentException("search 必须是第一个管道段");
                    search = conditions(t, 1);
                }
                case "where" -> {
                    if (s == 0) throw new IllegalArgumentException("where 前必须先有 search");
                    where = conditions(t, 1);
                }
                case "stats" -> {
                    if (s == 0) throw new IllegalArgumentException("stats 前必须先有 search");
                    if (agg != null) throw new IllegalArgumentException("一条管道只允许一个 stats 段");
                    AggGroup parsed = parseStats(t);
                    agg = parsed.agg;
                    groupBy = parsed.groupBy;
                }
                case "sort" -> {
                    if (s == 0) throw new IllegalArgumentException("sort 前必须先有 search");
                    if (t.size() < 2 || t.size() > 3) throw new IllegalArgumentException("sort 用法: sort <字段> [asc|desc]");
                    String field = pseudoOrField(t.get(1));
                    boolean desc = t.size() == 3 && "desc".equalsIgnoreCase(t.get(2));
                    if (t.size() == 3 && !desc && !"asc".equalsIgnoreCase(t.get(2))) {
                        throw new IllegalArgumentException("sort 方向只能是 asc 或 desc");
                    }
                    sort = new PipeModel.Sort(field, desc);
                }
                case "top" -> {
                    if (s == 0) throw new IllegalArgumentException("top 前必须先有 search");
                    if (t.size() != 4 || !"by".equalsIgnoreCase(t.get(2))) {
                        throw new IllegalArgumentException("top 用法: top <N> by <字段>");
                    }
                    top = parseLimit(t.get(1), "top");
                    topField = pseudoOrField(t.get(3));
                }
                case "head" -> {
                    if (s == 0) throw new IllegalArgumentException("head 前必须先有 search");
                    if (t.size() != 2) throw new IllegalArgumentException("head 用法: head <N>");
                    head = parseLimit(t.get(1), "head");
                }
                default -> throw new IllegalArgumentException("不支持的管道段: " + t.get(0));
            }
        }
        if (search.isEmpty()) {
            throw new IllegalArgumentException("search 段至少需要 1 个条件（例如 search threatLevel>=4）");
        }
        return new PipeModel.Query(search, where, agg, groupBy, sort, top, head, topField);
    }

    private List<PipeModel.Condition> conditions(List<String> tokens, int from) {
        int i = from;
        List<PipeModel.Condition> out = new ArrayList<>();
        while (i < tokens.size()) {
            String token = tokens.get(i);
            if ("and".equalsIgnoreCase(token)) {
                i++;
                continue;
            }
            if (i + 2 >= tokens.size()) {
                throw new IllegalArgumentException("条件不完整，应为 <字段><操作符><值>: " + token);
            }
            String field = PipeFieldCatalog.get(token).name();
            String op = normalizeOp(tokens.get(i + 1));
            String value = PipeFieldCatalog.value(tokens.get(i + 2), field);
            out.add(new PipeModel.Condition(field, op, value));
            i += 3;
            if (out.size() > 10) {
                throw new IllegalArgumentException("单个管道段条件过多（上限 10）");
            }
        }
        if (out.isEmpty()) {
            throw new IllegalArgumentException("管道段缺少过滤条件");
        }
        return List.copyOf(out);
    }

    private AggGroup parseStats(List<String> t) {
        int i = 1;
        if (i >= t.size()) throw new IllegalArgumentException("stats 缺少聚合函数");
        String func = t.get(i++).toLowerCase(Locale.ROOT);
        String field = null;
        if (!FUNCS.contains(func)) throw new IllegalArgumentException("不支持的聚合函数: " + func);
        if (i < t.size() && "(".equals(t.get(i))) {
            i++;
            if (i >= t.size()) throw new IllegalArgumentException("stats 聚合字段为空");
            field = t.get(i++);
            if (i >= t.size() || !")".equals(t.get(i))) throw new IllegalArgumentException("stats 缺少右括号");
            i++;
        }
        if ("count".equals(func)) {
            field = null;
        } else {
            field = PipeFieldCatalog.get(field).name();
            if (!PipeFieldCatalog.isNumeric(field)) {
                throw new IllegalArgumentException("sum/avg/min/max 只支持数值字段: " + field);
            }
        }
        if (i >= t.size() || !"by".equalsIgnoreCase(t.get(i))) {
            throw new IllegalArgumentException("stats 用法: stats count|sum(field) by <字段>");
        }
        i++;
        List<String> groups = new ArrayList<>();
        while (i < t.size()) {
            String token = t.get(i++);
            if (",".equals(token)) continue;
            groups.add(PipeFieldCatalog.get(token).name());
            if (groups.size() > 3) throw new IllegalArgumentException("stats by 分组字段过多（上限 3）");
        }
        if (groups.isEmpty()) throw new IllegalArgumentException("stats 缺少 by 分组字段");
        return new AggGroup(new PipeModel.Agg(func, field), List.copyOf(groups));
    }

    private record AggGroup(PipeModel.Agg agg, List<String> groupBy) {
    }

    private int parseLimit(String raw, String stage) {
        int n;
        try {
            n = Integer.parseInt(raw);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(stage + " 的 N 必须为整数: " + raw);
        }
        if (n <= 0 || n > 1000) {
            throw new IllegalArgumentException(stage + " 的 N 必须在 1~1000 之间");
        }
        return n;
    }

    /** stats 结果可用 count/metric 作为排序键，其余字段走白名单 */
    private String pseudoOrField(String raw) {
        if (raw == null) throw new IllegalArgumentException("缺少字段名");
        String v = raw.trim();
        if ("count".equalsIgnoreCase(v) || "metric".equalsIgnoreCase(v)) return v.toLowerCase(java.util.Locale.ROOT);
        return PipeFieldCatalog.get(v).name();
    }

    private String normalizeOp(String raw) {
        String op = raw == null ? "" : raw.toLowerCase(Locale.ROOT);
        return switch (op) {
            case "=" , "==" -> "eq";
            case "!=" , "<>" -> "neq";
            case ">" -> "gt";
            case ">=" -> "gte";
            case "<" -> "lt";
            case "<=" -> "lte";
            case "like" -> "like";
            default -> throw new IllegalArgumentException("不支持的操作符: " + raw);
        };
    }

    /** 按 | 切段，再按空白/操作符/逗号/括号切 token；引号内内容整体作为一个 token */
    private List<List<String>> splitStages(String src) {
        List<List<String>> stages = new ArrayList<>();
        List<String> current = new ArrayList<>();
        int i = 0;
        while (i < src.length()) {
            char c = src.charAt(i);
            if (Character.isWhitespace(c)) {
                i++;
                continue;
            }
            if (c == '|') {
                if (!current.isEmpty()) stages.add(List.copyOf(current));
                current = new ArrayList<>();
                i++;
                continue;
            }
            if (c == '"' || c == '\'') {
                char quote = c;
                StringBuilder sb = new StringBuilder();
                i++;
                while (i < src.length() && src.charAt(i) != quote) sb.append(src.charAt(i++));
                if (i >= src.length()) throw new IllegalArgumentException("引号未闭合");
                i++;
                current.add(sb.toString());
                continue;
            }
            if (c == ',' || c == '(' || c == ')') {
                current.add(String.valueOf(c));
                i++;
                continue;
            }
            if (OPS.contains(String.valueOf(c))) {
                StringBuilder sb = new StringBuilder();
                sb.append(c);
                i++;
                if (i < src.length() && (src.charAt(i) == '=' || (c == '<' && src.charAt(i) == '>'))) {
                    sb.append(src.charAt(i++));
                }
                current.add(sb.toString());
                continue;
            }
            StringBuilder sb = new StringBuilder();
            while (i < src.length()) {
                char n = src.charAt(i);
                if (Character.isWhitespace(n) || n == '|' || n == ',' || n == '(' || n == ')'
                        || n == '"' || n == '\'' || OPS.contains(String.valueOf(n))) break;
                sb.append(n);
                i++;
            }
            if (sb.length() > 0) current.add(sb.toString());
            else throw new IllegalArgumentException("无法解析的字符: " + c);
        }
        if (!current.isEmpty()) stages.add(List.copyOf(current));
        return stages;
    }
}
