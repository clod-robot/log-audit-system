package com.audit.detection;

import com.audit.threatintel.AttackTactic;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Sigma 规则子集导入解析器：把 Sigma YAML（logsource / detection / condition / timeframe / level / tags）
 * 映射为现有 {@code RuleEngine} 能直接执行的 {@code SecurityRule} 表达。
 *
 * <p><b>支持的子集</b>：
 * <ul>
 *   <li>detection 选择项：字段映射（多字段 AND）、字段值为列表（OR）、<code>|all</code>、<code>|contains</code>、
 *       <code>|startswith</code>、<code>|endswith</code>、<code>|re</code>；选择项为列表表示 OR；
 *       关键字列表按 contains 匹配。</li>
 *   <li>condition：<code>and / or / not</code>、括号、<code>1 of selection*</code>、<code>all of them</code>、
 *       <code>any of them</code>；阈值 <code>... | count() [by field] &gt; N</code> 映射为 threshold 规则。</li>
 *   <li>timeframe（如 <code>5m</code> / <code>1h</code> / <code>1d</code>）映射为阈值规则时间窗。</li>
 *   <li>tags 中的 <code>attack.tXXXX</code> → ATT&amp;CK 技术编号，<code>attack.credential_access</code> → 战术。</li>
 * </ul>
 *
 * <p><b>语义说明</b>：RuleEngine 的 simple 规则是对原始报文文本做正则匹配，没有结构化字段索引，
 * 因此字段名不参与匹配，只有值会编译为「带词边界的字面量 / 包含 / 前后缀 / 正则」片段；
 * 选择内的多字段为 AND（各字段值都出现在文本中），列表为 OR。单条规则编译后的正则不得超过
 * {@link #MAX_REGEX_LEN}（与 RuleEngine / RuleController 的上限一致，避免 ReDoS）。</p>
 *
 * <p>不支持的修饰符（base64/base64offset/cidr/gt/lt/expand/windash 等）会明确报错，不会静默降级。</p>
 */
public final class SigmaRuleParser {

    public static final int MAX_REGEX_LEN = 512;
    public static final int MAX_DOCS = 200;
    private static final int MAX_YAML_CHARS = 1_000_000;
    private static final int MAX_LITERAL_LEN = 200;
    private static final Pattern THRESHOLD = Pattern.compile(
            "^(.*?)\\s*\\|\\s*count\\(\\s*\\)\\s*(?:by\\s+[A-Za-z0-9_.]+\\s*)?(>=|>)\\s*(\\d+)\\s*$",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern TIMEFRAME = Pattern.compile("^(\\d+)\\s*([smhd])$", Pattern.CASE_INSENSITIVE);
    private static final Pattern TOKEN = Pattern.compile("[A-Za-z0-9_.*\\-]+|[()]");

    private SigmaRuleParser() {
    }

    /** 解析成功的一条规则 */
    public record Parsed(String ruleCode, String title, String description, String category,
                         String tactic, String tacticName, String technique,
                         int threatLevel, int riskScore, String ruleType, String conditionExpr,
                         Integer timeWindow, Integer threshold, List<String> tags,
                         String logsource, String level) {
    }

    /** 单条解析结果：成功时 parsed 非空，失败时 error 非空 */
    public record Outcome(int index, String title, Parsed parsed, String error) {
        public boolean ok() {
            return parsed != null;
        }
    }

    /**
     * 解析 YAML 多文档内容（<code>---</code> 分隔）。单条失败不影响其他条目，错误逐条返回。
     */
    public static List<Outcome> parseAll(String content) {
        if (content == null || content.isBlank()) {
            throw new IllegalArgumentException("Sigma 规则内容为空");
        }
        if (content.length() > MAX_YAML_CHARS) {
            throw new IllegalArgumentException("Sigma 规则内容超过 1MB 上限");
        }
        LoaderOptions opts = new LoaderOptions();
        opts.setCodePointLimit(MAX_YAML_CHARS);
        Yaml yaml = new Yaml(new SafeConstructor(opts));
        Iterable<Object> docs;
        try {
            docs = yaml.loadAll(content);
        } catch (Exception e) {
            throw new IllegalArgumentException("YAML 解析失败: " + firstLine(e.getMessage()));
        }
        List<Outcome> out = new ArrayList<>();
        int idx = 0;
        for (Object doc : docs) {
            idx++;
            if (idx > MAX_DOCS) {
                out.add(new Outcome(idx, null, null, "超过单次导入 " + MAX_DOCS + " 条上限"));
                break;
            }
            if (doc == null) continue; // 空文档（多余的分隔符）
            String title = null;
            try {
                if (!(doc instanceof Map<?, ?> map)) {
                    throw new IllegalArgumentException("规则文档必须是 YAML 映射");
                }
                Map<String, Object> rule = stringKeys(map);
                title = str(rule.get("title"));
                Parsed p = parseRule(rule, title, idx);
                out.add(new Outcome(idx, title, p, null));
            } catch (Exception e) {
                out.add(new Outcome(idx, title, null, firstLine(e.getMessage())));
            }
        }
        if (out.isEmpty()) {
            throw new IllegalArgumentException("未找到任何 Sigma 规则（内容为空或仅注释）");
        }
        return out;
    }

    @SuppressWarnings("unchecked")
    private static Parsed parseRule(Map<String, Object> rule, String title, int idx) {
        if (title == null || title.isBlank()) {
            throw new IllegalArgumentException("缺少 title");
        }
        if (title.length() > 200) title = title.substring(0, 200);
        String level = str(rule.get("level"));
        String levelNorm = level == null ? "medium" : level.trim().toLowerCase(Locale.ROOT);
        int threatLevel = switch (levelNorm) {
            case "critical" -> 5;
            case "high" -> 4;
            case "medium" -> 3;
            case "low" -> 2;
            case "informational" -> 1;
            default -> throw new IllegalArgumentException("不支持的 level: " + level);
        };
        int riskScore = threatLevel * 20;

        Map<String, Object> logsource = rule.get("logsource") instanceof Map<?, ?> ls ? stringKeys(ls) : Map.of();
        String logsourceSummary = summarizeLogsource(logsource);

        Object detObj = rule.get("detection");
        if (!(detObj instanceof Map<?, ?> detRaw)) {
            throw new IllegalArgumentException("缺少 detection 映射");
        }
        Map<String, Object> detection = stringKeys(detRaw);
        String conditionRaw = str(detection.get("condition"));
        if (conditionRaw == null || conditionRaw.isBlank()) {
            throw new IllegalArgumentException("缺少 detection.condition");
        }

        // 选择项：除 condition / timeframe 外的键
        Map<String, String> selections = new LinkedHashMap<>();
        for (Map.Entry<String, Object> e : detection.entrySet()) {
            String k = e.getKey();
            if ("condition".equals(k) || "timeframe".equals(k)) continue;
            if (e.getValue() == null) {
                throw new IllegalArgumentException("选择项 " + k + " 为空");
            }
            selections.put(k, selectionFrag(e.getValue()));
        }
        if (selections.isEmpty()) {
            throw new IllegalArgumentException("detection 中没有任何选择项");
        }

        // 阈值语法：condition: <base> | count() [by x] > N
        String ruleType = "simple";
        Integer threshold = null;
        Integer timeWindow = null;
        String baseCondition = conditionRaw.trim();
        Matcher tm = THRESHOLD.matcher(baseCondition);
        if (tm.matches()) {
            baseCondition = tm.group(1).trim();
            if (baseCondition.isEmpty()) {
                throw new IllegalArgumentException("阈值条件缺少匹配表达式");
            }
            long n;
            try {
                n = Long.parseLong(tm.group(3));
            } catch (NumberFormatException ex) {
                throw new IllegalArgumentException("阈值数字非法: " + tm.group(3));
            }
            long th = ">".equals(tm.group(2)) ? n + 1 : n;
            if (th < 1 || th > 1_000_000) {
                throw new IllegalArgumentException("阈值超出范围(1-1000000): " + th);
            }
            threshold = (int) th;
            ruleType = "threshold";
            timeWindow = parseTimeframe(str(detection.get("timeframe")));
        } else if (detection.get("timeframe") != null) {
            // 简单规则带 timeframe 无意义，忽略但校验格式
            parseTimeframe(str(detection.get("timeframe")));
        }

        String astRegex = translate(parseCondition(baseCondition, selections), selections);
        String regex = "(?is)" + astRegex;
        if (regex.length() > MAX_REGEX_LEN) {
            throw new IllegalArgumentException("编译后的条件表达式长度 " + regex.length()
                    + " 超过上限 " + MAX_REGEX_LEN + "，请拆分规则或简化选择项");
        }
        try {
            Pattern.compile(regex, Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE | Pattern.DOTALL);
        } catch (Exception e) {
            throw new IllegalArgumentException("编译正则失败: " + firstLine(e.getMessage()));
        }

        // tags → ATT&CK
        List<String> tags = new ArrayList<>();
        String tactic = null, technique = null;
        if (rule.get("tags") instanceof List<?> tagList) {
            for (Object t : tagList) {
                String tag = str(t);
                if (tag == null || tag.isBlank()) continue;
                tag = tag.trim();
                tags.add(tag.length() > 64 ? tag.substring(0, 64) : tag);
                String lower = tag.toLowerCase(Locale.ROOT);
                if (lower.startsWith("attack.")) {
                    String rest = lower.substring("attack.".length());
                    if (rest.matches("t\\d{4}(\\.\\d{3})?")) {
                        if (technique == null) {
                            technique = rest.substring(0, 5).toUpperCase(Locale.ROOT);
                        }
                    } else if (tactic == null) {
                        String key = tacticKey(rest.replace('_', '-'));
                        if (key != null) tactic = key;
                    }
                }
            }
        }
        if (tactic == null && technique != null) {
            // 只有技术编号时尝试按常见技术归类（未命中保持为空，不臆造）
            tactic = techniqueTactic(technique);
        }
        String tacticName = tactic == null ? null : AttackTactic.name(tactic);
        String category = categoryOf(tactic);
        String description = buildDescription(rule, logsourceSummary);
        String sigmaId = str(rule.get("id"));
        String ruleCode = "SIGMA-" + shortHash(sigmaId == null || sigmaId.isBlank() ? title : sigmaId);

        return new Parsed(ruleCode, title, description, category, tactic, tacticName, technique,
                threatLevel, riskScore, ruleType, regex, timeWindow, threshold, tags,
                logsourceSummary, levelNorm);
    }

    // ==================== 选择项 → 片段 ====================

    private static String selectionFrag(Object sel) {
        if (sel instanceof Map<?, ?> m) {
            return mapFrag(stringKeys(m));
        }
        if (sel instanceof List<?> list) {
            if (list.isEmpty()) throw new IllegalArgumentException("选择项列表为空");
            boolean maps = list.stream().anyMatch(o -> o instanceof Map);
            if (maps) {
                List<String> parts = new ArrayList<>();
                for (Object o : list) {
                    if (o instanceof Map<?, ?> om) {
                        parts.add(mapFrag(stringKeys(om)));
                    } else if (o != null) {
                        parts.add(literalFrag(o, "contains"));
                    }
                }
                return orFrag(parts);
            }
            List<String> parts = new ArrayList<>();
            for (Object o : list) {
                if (o == null) throw new IllegalArgumentException("关键字列表含空值");
                parts.add(literalFrag(o, "contains"));
            }
            return orFrag(parts);
        }
        if (sel instanceof String || sel instanceof Number || sel instanceof Boolean) {
            return literalFrag(sel, "contains");
        }
        throw new IllegalArgumentException("不支持的选择项类型: " + sel.getClass().getSimpleName());
    }

    private static String mapFrag(Map<String, Object> map) {
        if (map.isEmpty()) throw new IllegalArgumentException("选择项映射为空");
        List<String> parts = new ArrayList<>();
        for (Map.Entry<String, Object> e : map.entrySet()) {
            parts.add(fieldClause(e.getKey(), e.getValue()));
        }
        return andFrag(parts);
    }

    @SuppressWarnings("unchecked")
    private static String fieldClause(String key, Object value) {
        String[] segments = key.split("\\|");
        String field = segments[0] == null ? "" : segments[0].trim();
        if (field.isEmpty()) throw new IllegalArgumentException("字段名为空: " + key);
        Set<String> mods = new LinkedHashSet<>();
        for (int i = 1; i < segments.length; i++) {
            String m = segments[i].trim().toLowerCase(Locale.ROOT);
            if (!m.isEmpty()) mods.add(m);
        }
        boolean all = mods.remove("all");
        boolean isRe = mods.remove("re");
        String mode = "equals";
        for (String cand : List.of("contains", "startswith", "endswith", "equals")) {
            if (mods.remove(cand)) {
                mode = cand;
                break;
            }
        }
        if (!mods.isEmpty()) {
            throw new IllegalArgumentException("不支持的 Sigma 修饰符: " + mods + "（字段 " + key + "）");
        }
        List<Object> values = new ArrayList<>();
        if (value instanceof List<?> l) {
            values.addAll(l);
        } else if (value != null) {
            values.add(value);
        }
        if (values.isEmpty()) {
            throw new IllegalArgumentException("字段 " + key + " 的匹配值为空");
        }
        List<String> parts = new ArrayList<>();
        for (Object v : values) {
            if (v == null) throw new IllegalArgumentException("字段 " + key + " 不支持空值匹配");
            if (isRe) {
                parts.add(regexFrag(String.valueOf(v)));
            } else {
                parts.add(literalFrag(v, mode));
            }
        }
        return (all || parts.size() == 1) ? andFrag(parts) : orFrag(parts);
    }

    private static String literalFrag(Object value, String mode) {
        String s = String.valueOf(value);
        if (s.isBlank()) throw new IllegalArgumentException("匹配值为空字符串");
        if (s.length() > MAX_LITERAL_LEN) {
            throw new IllegalArgumentException("匹配值过长(>" + MAX_LITERAL_LEN + "): " + s.substring(0, 20) + "...");
        }
        String q = Pattern.quote(s);
        return switch (mode) {
            case "contains" -> q;
            case "startswith" -> "(?:^|[^A-Za-z0-9_])" + q;
            case "endswith" -> q + "(?:$|[^A-Za-z0-9_])";
            default -> "(?:^|[^A-Za-z0-9_])" + q + "(?:$|[^A-Za-z0-9_])";
        };
    }

    private static String regexFrag(String re) {
        if (re.isBlank()) throw new IllegalArgumentException("正则值为空");
        if (re.length() > 200) throw new IllegalArgumentException("|re 正则过长(>200)");
        try {
            Pattern.compile(re);
        } catch (Exception e) {
            throw new IllegalArgumentException("|re 正则非法: " + firstLine(e.getMessage()));
        }
        return "(?:" + re + ")";
    }

    private static String andFrag(List<String> parts) {
        if (parts.size() == 1) return parts.get(0);
        StringBuilder sb = new StringBuilder();
        for (String p : parts) sb.append("(?=[\\s\\S]*?(?:").append(p).append("))");
        return sb.toString();
    }

    private static String orFrag(List<String> parts) {
        if (parts.size() == 1) return parts.get(0);
        StringBuilder sb = new StringBuilder("(?:");
        for (int i = 0; i < parts.size(); i++) {
            if (i > 0) sb.append("|");
            sb.append("(?:").append(parts.get(i)).append(")");
        }
        return sb.append(")").toString();
    }

    // ==================== condition 解析（递归下降） ====================

    private sealed interface Expr permits Atom, Not, And, Or {
    }

    private record Atom(String selection) implements Expr {
    }

    private record Not(Expr inner) implements Expr {
    }

    private record And(List<Expr> items) implements Expr {
    }

    private record Or(List<Expr> items) implements Expr {
    }

    private static Expr parseCondition(String condition, Map<String, String> selections) {
        List<String> tokens = new ArrayList<>();
        Matcher m = TOKEN.matcher(condition);
        int last = 0;
        while (m.find()) {
            if (m.start() != last) {
                String gap = condition.substring(last, m.start()).trim();
                if (!gap.isEmpty()) throw new IllegalArgumentException("无法解析的条件片段: " + gap);
            }
            tokens.add(m.group());
            last = m.end();
        }
        String tail = condition.substring(last).trim();
        if (!tail.isEmpty()) throw new IllegalArgumentException("无法解析的条件片段: " + tail);
        if (tokens.isEmpty()) throw new IllegalArgumentException("condition 为空");
        Cursor cur = new Cursor(tokens, selections);
        Expr e = cur.parseOr();
        if (cur.pos < tokens.size()) {
            throw new IllegalArgumentException("condition 语法错误：多余的 token '" + tokens.get(cur.pos) + "'");
        }
        return e;
    }

    private static final class Cursor {
        final List<String> tokens;
        final Map<String, String> selections;
        int pos = 0;

        Cursor(List<String> tokens, Map<String, String> selections) {
            this.tokens = tokens;
            this.selections = selections;
        }

        String peek() {
            return pos < tokens.size() ? tokens.get(pos) : null;
        }

        boolean isKeyword(String kw) {
            String t = peek();
            return t != null && t.equalsIgnoreCase(kw);
        }

        Expr parseOr() {
            List<Expr> items = new ArrayList<>();
            items.add(parseAnd());
            while (isKeyword("or")) {
                pos++;
                items.add(parseAnd());
            }
            return items.size() == 1 ? items.get(0) : new Or(items);
        }

        Expr parseAnd() {
            List<Expr> items = new ArrayList<>();
            items.add(parseNot());
            while (isKeyword("and")) {
                pos++;
                items.add(parseNot());
            }
            return items.size() == 1 ? items.get(0) : new And(items);
        }

        Expr parseNot() {
            if (isKeyword("not")) {
                pos++;
                return new Not(parseNot());
            }
            return parsePrimary();
        }

        Expr parsePrimary() {
            String t = peek();
            if (t == null) throw new IllegalArgumentException("condition 提前结束");
            if ("(".equals(t)) {
                pos++;
                Expr e = parseOr();
                if (!")".equals(peek())) throw new IllegalArgumentException("缺少右括号");
                pos++;
                return e;
            }
            if (")".equals(t)) throw new IllegalArgumentException("多余的右括号");
            // 量词：N of pattern / all of pattern / any of pattern
            if ((t.equalsIgnoreCase("all") || t.equalsIgnoreCase("any") || t.matches("\\d+"))
                    && pos + 1 < tokens.size() && tokens.get(pos + 1).equalsIgnoreCase("of")) {
                String q = t.toLowerCase(Locale.ROOT);
                pos += 2;
                String pat = peek();
                if (pat == null) throw new IllegalArgumentException("'of' 后缺少选择项模式");
                pos++;
                return quantifier(q, pat);
            }
            pos++;
            if (!selections.containsKey(t)) {
                throw new IllegalArgumentException("condition 引用了不存在的选择项: " + t);
            }
            return new Atom(t);
        }

        Expr quantifier(String q, String pattern) {
            List<String> names = new ArrayList<>();
            if (pattern.equalsIgnoreCase("them")) {
                names.addAll(selections.keySet());
            } else if (pattern.endsWith("*")) {
                String prefix = pattern.substring(0, pattern.length() - 1);
                for (String name : selections.keySet()) {
                    if (name.startsWith(prefix)) names.add(name);
                }
            } else if (selections.containsKey(pattern)) {
                names.add(pattern);
            }
            if (names.isEmpty()) {
                throw new IllegalArgumentException("量词模式 [" + pattern + "] 未匹配到任何选择项");
            }
            if (q.equals("all")) {
                List<Expr> items = new ArrayList<>();
                for (String n : names) items.add(new Atom(n));
                return items.size() == 1 ? items.get(0) : new And(items);
            }
            if (q.equals("any")) {
                List<Expr> items = new ArrayList<>();
                for (String n : names) items.add(new Atom(n));
                return items.size() == 1 ? items.get(0) : new Or(items);
            }
            int k = Integer.parseInt(q);
            if (k <= 0) throw new IllegalArgumentException("量词数量必须为正整数: " + q);
            if (k == 1) {
                List<Expr> items = new ArrayList<>();
                for (String n : names) items.add(new Atom(n));
                return items.size() == 1 ? items.get(0) : new Or(items);
            }
            if (k > names.size()) {
                throw new IllegalArgumentException("量词 " + k + " of 超过选择项数量 " + names.size());
            }
            if (k == names.size()) {
                List<Expr> items = new ArrayList<>();
                for (String n : names) items.add(new Atom(n));
                return new And(items);
            }
            if (names.size() > 6) {
                throw new IllegalArgumentException("'" + k + " of' 在超过 6 个选择项时暂不支持（组合爆炸），请改用 and/or 显式表达");
            }
            // 至少 k 个：枚举全部 k 组合，每个组合是 AND，整体是 OR
            List<Expr> combos = new ArrayList<>();
            combine(names, 0, k, new ArrayList<>(), combos);
            return new Or(combos);
        }

        private void combine(List<String> names, int start, int k, List<String> cur, List<Expr> out) {
            if (cur.size() == k) {
                List<Expr> items = new ArrayList<>();
                for (String n : cur) items.add(new Atom(n));
                out.add(new And(items));
                return;
            }
            for (int i = start; i <= names.size() - (k - cur.size()); i++) {
                cur.add(names.get(i));
                combine(names, i + 1, k, cur, out);
                cur.remove(cur.size() - 1);
            }
        }
    }

    /** 把条件 AST 翻译为从位置 0 起判定的零宽断言正则 */
    private static String translate(Expr e, Map<String, String> selections) {
        if (e instanceof Atom a) {
            return "(?=[\\s\\S]*?(?:" + selections.get(a.selection()) + "))";
        }
        if (e instanceof Not n) {
            return "(?!" + translate(n.inner(), selections) + ")";
        }
        if (e instanceof And a) {
            StringBuilder sb = new StringBuilder();
            for (Expr item : a.items()) sb.append(translate(item, selections));
            return sb.toString();
        }
        if (e instanceof Or o) {
            StringBuilder sb = new StringBuilder("(?:");
            for (int i = 0; i < o.items().size(); i++) {
                if (i > 0) sb.append("|");
                sb.append(translate(o.items().get(i), selections));
            }
            return sb.append(")").toString();
        }
        throw new IllegalStateException("未知表达式类型");
    }

    // ==================== 其他工具 ====================

    private static Integer parseTimeframe(String tf) {
        if (tf == null || tf.isBlank()) return 300;
        Matcher m = TIMEFRAME.matcher(tf.trim());
        if (!m.matches()) throw new IllegalArgumentException("不支持的 timeframe: " + tf);
        long n = Long.parseLong(m.group(1));
        long sec = switch (m.group(2).toLowerCase(Locale.ROOT)) {
            case "s" -> n;
            case "m" -> n * 60;
            case "h" -> n * 3600;
            default -> n * 86400;
        };
        if (sec < 1 || sec > 86400) throw new IllegalArgumentException("timeframe 超出范围(1s-1d): " + tf);
        return (int) sec;
    }

    private static String tacticKey(String normalized) {
        for (String key : AttackTactic.TACTICS.keySet()) {
            if (key.equalsIgnoreCase(normalized)) return key;
        }
        return null;
    }

    private static String techniqueTactic(String technique) {
        return switch (technique) {
            case "T1110" -> "Credential-Access";
            case "T1071", "T1571" -> "Command-and-Control";
            case "T1078", "T1133" -> "Initial-Access";
            case "T1068", "T1548" -> "Privilege-Escalation";
            case "T1041", "T1048", "T1567" -> "Exfiltration";
            case "T1059", "T1204", "T1106" -> "Execution";
            case "T1499", "T1486", "T1485" -> "Impact";
            case "T1082", "T1087", "T1046" -> "Discovery";
            case "T1005", "T1560" -> "Collection";
            case "T1021", "T1570" -> "Lateral-Movement";
            case "T1547", "T1053", "T1136" -> "Persistence";
            case "T1070", "T1218", "T1562" -> "Defense-Evasion";
            case "T1595", "T1592" -> "Reconnaissance";
            default -> null;
        };
    }

    private static String categoryOf(String tactic) {
        if (tactic == null) return "应用攻击";
        return switch (tactic) {
            case "Credential-Access" -> "暴力破解";
            case "Command-and-Control" -> "C&C通信";
            case "Initial-Access" -> "账号异常";
            case "Privilege-Escalation" -> "权限提升";
            case "Exfiltration" -> "数据外泄";
            case "Execution" -> "恶意代码";
            case "Impact" -> "网络攻击";
            case "Discovery" -> "合规基线";
            case "Collection" -> "数据库审计";
            default -> "应用攻击";
        };
    }

    private static String buildDescription(Map<String, Object> rule, String logsource) {
        String desc = str(rule.get("description"));
        StringBuilder sb = new StringBuilder("Sigma 导入");
        if (desc != null && !desc.isBlank()) {
            sb.append("：").append(desc.trim());
        } else {
            sb.append("规则：").append(str(rule.get("title")));
        }
        if (logsource != null && !logsource.isBlank()) {
            sb.append(" [").append(logsource).append("]");
        }
        String s = sb.toString();
        return s.length() > 500 ? s.substring(0, 500) : s;
    }

    private static String summarizeLogsource(Map<String, Object> logsource) {
        List<String> parts = new ArrayList<>();
        for (String k : List.of("category", "product", "service")) {
            String v = str(logsource.get(k));
            if (v != null && !v.isBlank()) parts.add(k + "=" + v.trim());
        }
        return String.join(", ", parts);
    }

    private static String shortHash(String s) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-1");
            byte[] d = md.digest(s.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(d).substring(0, 10).toUpperCase(Locale.ROOT);
        } catch (Exception e) {
            return Integer.toHexString(s.hashCode()).toUpperCase(Locale.ROOT);
        }
    }

    private static Map<String, Object> stringKeys(Map<?, ?> raw) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (Map.Entry<?, ?> e : raw.entrySet()) {
            if (e.getKey() == null) continue;
            out.put(String.valueOf(e.getKey()), e.getValue());
        }
        return out;
    }

    private static String str(Object o) {
        if (o == null) return null;
        return String.valueOf(o);
    }

    private static String firstLine(String s) {
        if (s == null) return "未知错误";
        int i = s.indexOf('\n');
        String line = i >= 0 ? s.substring(0, i) : s;
        return line.length() > 300 ? line.substring(0, 300) : line;
    }
}
