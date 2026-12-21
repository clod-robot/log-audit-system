package com.audit.soar;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * 剧本条件表达式求值器（自研递归下降解析，不使用 SpEL/脚本引擎，避免注入与性能风险）。
 *
 * <p>支持语法（长度上限 500 字符）：</p>
 * <ul>
 *   <li>变量：{@code sourceIp}、{@code alert.threatLevel}（点号取嵌套 Map），缺失变量按 null 处理</li>
 *   <li>字面量：数字、单/双引号字符串、{@code true/false/null}</li>
 *   <li>比较：{@code == != > >= < <=}，两侧均可转数字时按数值比较，否则按字符串比较</li>
 *   <li>文本：{@code contains}、{@code startsWith}、{@code endsWith}、{@code matches}（正则 find）、
 *       {@code in (...)} 列表包含</li>
 *   <li>逻辑：{@code && || !}（亦接受 {@code and/or/not}），括号分组</li>
 * </ul>
 */
public final class ConditionEvaluator {

    public static final int MAX_EXPR_LENGTH = 500;
    private static final int MAX_REGEX_LENGTH = 200;
    private static final Pattern NUMBER = Pattern.compile("\\d+(\\.\\d+)?");

    private ConditionEvaluator() {
    }

    /** 编译后的表达式节点 */
    public interface Expr {
        Object eval(Map<String, Object> vars);
    }

    /** 编译并校验表达式，语法错误抛 IllegalArgumentException */
    public static Expr compile(String expression) {
        if (expression == null || expression.isBlank()) {
            throw new IllegalArgumentException("条件表达式不能为空");
        }
        if (expression.length() > MAX_EXPR_LENGTH) {
            throw new IllegalArgumentException("条件表达式超过 " + MAX_EXPR_LENGTH + " 字符上限");
        }
        Parser parser = new Parser(tokenize(expression));
        Expr expr = parser.parseOr();
        Token tail = parser.peek();
        if (tail.type != TokenType.EOF) {
            throw new IllegalArgumentException("条件表达式语法错误：多余内容 '" + tail.text + "'");
        }
        return expr;
    }

    public static void validate(String expression) {
        compile(expression);
    }

    public static boolean evaluate(String expression, Map<String, Object> vars) {
        return truthy(compile(expression).eval(vars == null ? Map.of() : vars));
    }

    // ==================== 词法 ====================

    private enum TokenType { NUMBER, STRING, IDENT, OP, LPAREN, RPAREN, COMMA, EOF }

    private record Token(TokenType type, String text) {
    }

    private static List<Token> tokenize(String s) {
        List<Token> tokens = new ArrayList<>();
        int i = 0;
        int n = s.length();
        while (i < n) {
            char c = s.charAt(i);
            if (Character.isWhitespace(c)) {
                i++;
                continue;
            }
            if (c == '(') {
                tokens.add(new Token(TokenType.LPAREN, "("));
                i++;
                continue;
            }
            if (c == ')') {
                tokens.add(new Token(TokenType.RPAREN, ")"));
                i++;
                continue;
            }
            if (c == ',') {
                tokens.add(new Token(TokenType.COMMA, ","));
                i++;
                continue;
            }
            if (c == '\'' || c == '"') {
                char quote = c;
                StringBuilder sb = new StringBuilder();
                i++;
                boolean closed = false;
                while (i < n) {
                    char ch = s.charAt(i);
                    if (ch == '\\' && i + 1 < n) {
                        i++;
                        char esc = s.charAt(i);
                        sb.append(esc == 'n' ? '\n' : esc == 't' ? '\t' : esc);
                        i++;
                        continue;
                    }
                    if (ch == quote) {
                        closed = true;
                        i++;
                        break;
                    }
                    sb.append(ch);
                    i++;
                }
                if (!closed) {
                    throw new IllegalArgumentException("条件表达式语法错误：字符串未闭合");
                }
                tokens.add(new Token(TokenType.STRING, sb.toString()));
                continue;
            }
            if (Character.isDigit(c)) {
                int start = i;
                while (i < n && (Character.isDigit(s.charAt(i)) || s.charAt(i) == '.')) {
                    i++;
                }
                String num = s.substring(start, i);
                if (!NUMBER.matcher(num).matches()) {
                    throw new IllegalArgumentException("条件表达式语法错误：非法数字 '" + num + "'");
                }
                tokens.add(new Token(TokenType.NUMBER, num));
                continue;
            }
            // 双字符运算符
            if (i + 1 < n) {
                String two = s.substring(i, i + 2);
                if (two.equals("==") || two.equals("!=") || two.equals(">=") || two.equals("<=")
                        || two.equals("&&") || two.equals("||")) {
                    tokens.add(new Token(TokenType.OP, two));
                    i += 2;
                    continue;
                }
            }
            if (c == '>' || c == '<' || c == '!') {
                tokens.add(new Token(TokenType.OP, String.valueOf(c)));
                i++;
                continue;
            }
            if (Character.isLetter(c) || c == '_') {
                int start = i;
                while (i < n && (Character.isLetterOrDigit(s.charAt(i)) || s.charAt(i) == '_' || s.charAt(i) == '.')) {
                    i++;
                }
                tokens.add(new Token(TokenType.IDENT, s.substring(start, i)));
                continue;
            }
            throw new IllegalArgumentException("条件表达式语法错误：非法字符 '" + c + "'");
        }
        tokens.add(new Token(TokenType.EOF, ""));
        return tokens;
    }

    // ==================== 语法 ====================

    private static final class Parser {
        private final List<Token> tokens;
        private int pos = 0;

        Parser(List<Token> tokens) {
            this.tokens = tokens;
        }

        Token peek() {
            return tokens.get(pos);
        }

        Token next() {
            return tokens.get(pos++);
        }

        boolean matchOp(String op) {
            Token t = peek();
            if (t.type == TokenType.OP && t.text.equals(op)) {
                pos++;
                return true;
            }
            return false;
        }

        boolean matchKeyword(String kw) {
            Token t = peek();
            if (t.type == TokenType.IDENT && t.text.equalsIgnoreCase(kw)) {
                pos++;
                return true;
            }
            return false;
        }

        Expr parseOr() {
            Expr left = parseAnd();
            while (true) {
                boolean matched = matchOp("||") || (peek().type == TokenType.IDENT && peek().text.equalsIgnoreCase("or")
                        && (pos++ >= 0));
                if (!matched) {
                    break;
                }
                Expr right = parseAnd();
                Expr l = left;
                left = vars -> truthy(l.eval(vars)) || truthy(right.eval(vars));
            }
            return left;
        }

        Expr parseAnd() {
            Expr left = parseNot();
            while (true) {
                boolean matched = matchOp("&&") || (peek().type == TokenType.IDENT && peek().text.equalsIgnoreCase("and")
                        && (pos++ >= 0));
                if (!matched) {
                    break;
                }
                Expr right = parseNot();
                Expr l = left;
                left = vars -> truthy(l.eval(vars)) && truthy(right.eval(vars));
            }
            return left;
        }

        Expr parseNot() {
            if (matchOp("!") || matchKeyword("not")) {
                Expr inner = parseNot();
                return vars -> !truthy(inner.eval(vars));
            }
            return parseComparison();
        }

        Expr parseComparison() {
            Expr left = parsePrimary();
            Token t = peek();
            String op = null;
            if (t.type == TokenType.OP && (t.text.equals("==") || t.text.equals("!=") || t.text.equals(">")
                    || t.text.equals(">=") || t.text.equals("<") || t.text.equals("<="))) {
                pos++;
                op = t.text;
            } else if (t.type == TokenType.IDENT && (t.text.equalsIgnoreCase("contains")
                    || t.text.equalsIgnoreCase("startsWith") || t.text.equalsIgnoreCase("endsWith")
                    || t.text.equalsIgnoreCase("matches"))) {
                pos++;
                op = t.text.toLowerCase();
            } else if (t.type == TokenType.IDENT && t.text.equalsIgnoreCase("in")) {
                pos++;
                if (peek().type != TokenType.LPAREN) {
                    throw new IllegalArgumentException("条件表达式语法错误：in 后应为 (值1, 值2, ...)");
                }
                pos++;
                List<Expr> items = new ArrayList<>();
                if (peek().type == TokenType.RPAREN) {
                    throw new IllegalArgumentException("条件表达式语法错误：in 列表不能为空");
                }
                items.add(parsePrimary());
                while (peek().type == TokenType.COMMA) {
                    pos++;
                    items.add(parsePrimary());
                }
                if (peek().type != TokenType.RPAREN) {
                    throw new IllegalArgumentException("条件表达式语法错误：in 列表缺少右括号");
                }
                pos++;
                if (items.size() > 50) {
                    throw new IllegalArgumentException("条件表达式语法错误：in 列表最多 50 项");
                }
                Expr l = left;
                return vars -> {
                    Object lv = l.eval(vars);
                    for (Expr item : items) {
                        if (equalsValue(lv, item.eval(vars))) {
                            return true;
                        }
                    }
                    return false;
                };
            } else {
                return left;
            }
            Expr right = parsePrimary();
            String finalOp = op;
            Expr l = left;
            return vars -> compare(finalOp, l.eval(vars), right.eval(vars));
        }

        Expr parsePrimary() {
            Token t = peek();
            if (t.type == TokenType.LPAREN) {
                pos++;
                Expr inner = parseOr();
                if (peek().type != TokenType.RPAREN) {
                    throw new IllegalArgumentException("条件表达式语法错误：缺少右括号");
                }
                pos++;
                return inner;
            }
            if (t.type == TokenType.NUMBER) {
                pos++;
                double v = Double.parseDouble(t.text);
                return vars -> v;
            }
            if (t.type == TokenType.STRING) {
                pos++;
                String v = t.text;
                return vars -> v;
            }
            if (t.type == TokenType.IDENT) {
                pos++;
                String name = t.text;
                if (name.equalsIgnoreCase("true")) {
                    return vars -> Boolean.TRUE;
                }
                if (name.equalsIgnoreCase("false")) {
                    return vars -> Boolean.FALSE;
                }
                if (name.equalsIgnoreCase("null")) {
                    return vars -> null;
                }
                if (name.equalsIgnoreCase("and") || name.equalsIgnoreCase("or") || name.equalsIgnoreCase("not")
                        || name.equalsIgnoreCase("in")) {
                    throw new IllegalArgumentException("条件表达式语法错误：关键字 '" + name + "' 位置不正确");
                }
                return vars -> lookup(vars, name);
            }
            throw new IllegalArgumentException("条件表达式语法错误：意外的 '" + t.text + "'");
        }
    }

    // ==================== 求值 ====================

    private static Object lookup(Map<String, Object> vars, String name) {
        if (vars == null) {
            return null;
        }
        if (vars.containsKey(name)) {
            return vars.get(name);
        }
        if (!name.contains(".")) {
            return null;
        }
        Object cur = vars;
        for (String part : name.split("\\.")) {
            if (!(cur instanceof Map<?, ?> m)) {
                return null;
            }
            cur = m.get(part);
        }
        return cur;
    }

    private static boolean compare(String op, Object a, Object b) {
        switch (op) {
            case "==":
                return equalsValue(a, b);
            case "!=":
                return !equalsValue(a, b);
            case ">":
            case ">=":
            case "<":
            case "<=": {
                int cmp;
                Double da = toNumber(a);
                Double db = toNumber(b);
                if (da != null && db != null) {
                    cmp = Double.compare(da, db);
                } else if (a == null || b == null) {
                    return false;
                } else {
                    cmp = String.valueOf(a).compareTo(String.valueOf(b));
                }
                return switch (op) {
                    case ">" -> cmp > 0;
                    case ">=" -> cmp >= 0;
                    case "<" -> cmp < 0;
                    default -> cmp <= 0;
                };
            }
            case "contains":
                return a != null && b != null && String.valueOf(a).contains(String.valueOf(b));
            case "startswith":
                return a != null && b != null && String.valueOf(a).startsWith(String.valueOf(b));
            case "endswith":
                return a != null && b != null && String.valueOf(a).endsWith(String.valueOf(b));
            case "matches": {
                if (a == null || b == null) {
                    return false;
                }
                String regex = String.valueOf(b);
                if (regex.length() > MAX_REGEX_LENGTH) {
                    throw new IllegalArgumentException("matches 正则超过 " + MAX_REGEX_LENGTH + " 字符上限");
                }
                return Pattern.compile(regex).matcher(String.valueOf(a)).find();
            }
            default:
                throw new IllegalArgumentException("不支持的运算符: " + op);
        }
    }

    private static boolean equalsValue(Object a, Object b) {
        if (a == null || b == null) {
            return a == b;
        }
        Double da = toNumber(a);
        Double db = toNumber(b);
        if (da != null && db != null) {
            return Double.compare(da, db) == 0;
        }
        if (a instanceof Boolean || b instanceof Boolean) {
            return String.valueOf(a).equalsIgnoreCase(String.valueOf(b));
        }
        return String.valueOf(a).equals(String.valueOf(b));
    }

    private static Double toNumber(Object v) {
        if (v == null || v instanceof Boolean) {
            return null;
        }
        if (v instanceof Number n) {
            return n.doubleValue();
        }
        String s = String.valueOf(v).trim();
        if (s.isEmpty()) {
            return null;
        }
        try {
            return Double.parseDouble(s);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    public static boolean truthy(Object v) {
        if (v == null) {
            return false;
        }
        if (v instanceof Boolean b) {
            return b;
        }
        if (v instanceof Number n) {
            return n.doubleValue() != 0;
        }
        if (v instanceof CharSequence cs) {
            String s = cs.toString().trim();
            return !s.isEmpty() && !"false".equalsIgnoreCase(s);
        }
        if (v instanceof Collection<?> c) {
            return !c.isEmpty();
        }
        if (v instanceof Map<?, ?> m) {
            return !m.isEmpty();
        }
        return true;
    }
}
