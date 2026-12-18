package com.audit.normalizer.dp;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 【动态规划】日志序列对齐器
 *
 * <p>采用加权 Needleman-Wunsch 算法对「原始日志 token 序列」与「模板 token 序列」做全局对齐：
 * <ul>
 *   <li>完全相同的固定词：代价 0</li>
 *   <li>同一词法类型但取值不同（IP/数字/哈希/时间/URL 等变量）：代价 0.25</li>
 *   <li>其他替换 / 增删：代价 1</li>
 * </ul>
 * 相似度 = 1 - 最小编辑代价 / max(长度)。该相似度用于模板匹配、字段槽位抽取与未知日志聚类。</p>
 *
 * <p>无共享状态，可被解析线程池并发调用。</p>
 */
public final class SequenceAligner {

    /** 词法类型 */
    public enum TokenType {
        IP, IPV6, MAC, UUID, HASH, NUMBER, TIME, URL, EMAIL, QUOTED, WORD, PUNCT
    }

    private static final Pattern TOKEN = Pattern.compile(
            "\"[^\"]*\"|'[^']*'|[\\p{L}\\p{N}_.:@/\\\\-]+|\\S");
    private static final Pattern IPV4 = Pattern.compile("\\d{1,3}(?:\\.\\d{1,3}){3}(?::\\d{1,5})?");
    private static final Pattern IPV6 = Pattern.compile("(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}");
    private static final Pattern MAC = Pattern.compile("(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}");
    private static final Pattern UUID = Pattern.compile(
            "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}");
    private static final Pattern HASH = Pattern.compile("[0-9a-fA-F]{16,128}");
    private static final Pattern NUMBER = Pattern.compile("-?\\d+(?:\\.\\d+)?");
    private static final Pattern TIME = Pattern.compile(
            "\\d{4}-\\d{2}-\\d{2}(?:[T ]\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?(?:Z|[+-]\\d{2}:?\\d{2})?)?"
                    + "|\\d{2}:\\d{2}:\\d{2}"
                    + "|(?i)(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)\\s+\\d{1,2}\\s+\\d{2}:\\d{2}:\\d{2}");
    private static final Pattern URL = Pattern.compile(
            "(?i)(?:https?|ftp|ssh|smtp|jdbc)://\\S+|(?:\\.?/|\\\\)[\\w./\\-]{3,}");
    private static final Pattern EMAIL = Pattern.compile("[\\w.+-]+@[\\w-]+(?:\\.[\\w-]+)+");

    /** 单条日志最多参与对齐的 token 数，避免超长报文 O(n²) 膨胀 */
    private static final int MAX_TOKENS = 128;
    /** 参与对齐的最大字符数 */
    private static final int MAX_CHARS = 4096;

    private SequenceAligner() {
    }

    /** 分词：保留 IP/URL/时间等整体形态，标点单独成 token */
    public static List<String> tokenize(String text) {
        if (text == null || text.isBlank()) {
            return List.of();
        }
        String input = text.length() > MAX_CHARS ? text.substring(0, MAX_CHARS) : text;
        List<String> tokens = new ArrayList<>(64);
        Matcher m = TOKEN.matcher(input);
        while (m.find() && tokens.size() < MAX_TOKENS) {
            tokens.add(m.group());
        }
        return tokens;
    }

    /** 词法类型识别：模板学习时据此判断哪些 token 是变量槽位 */
    public static TokenType typeOf(String token) {
        if (token == null || token.isEmpty()) {
            return TokenType.PUNCT;
        }
        if (token.length() > 1 && (token.charAt(0) == '"' || token.charAt(0) == '\'')) {
            return TokenType.QUOTED;
        }
        if (IPV4.matcher(token).matches()) {
            return TokenType.IP;
        }
        if (token.indexOf(':') > 0 && IPV6.matcher(token).matches()) {
            return TokenType.IPV6;
        }
        if (MAC.matcher(token).matches()) {
            return TokenType.MAC;
        }
        if (UUID.matcher(token).matches()) {
            return TokenType.UUID;
        }
        if (HASH.matcher(token).matches()) {
            return TokenType.HASH;
        }
        if (TIME.matcher(token).matches()) {
            return TokenType.TIME;
        }
        if (URL.matcher(token).matches()) {
            return TokenType.URL;
        }
        if (EMAIL.matcher(token).matches()) {
            return TokenType.EMAIL;
        }
        if (NUMBER.matcher(token).matches()) {
            return TokenType.NUMBER;
        }
        char c = token.charAt(0);
        if (!Character.isLetterOrDigit(c) && c != '_') {
            return TokenType.PUNCT;
        }
        return TokenType.WORD;
    }

    /** 变量类型：同类型不同取值视为低代价替换 */
    public static boolean isVariableType(TokenType type) {
        return switch (type) {
            case IP, IPV6, MAC, UUID, HASH, NUMBER, TIME, URL, EMAIL, QUOTED -> true;
            case WORD, PUNCT -> false;
        };
    }

    /**
     * 全局对齐
     *
     * @param raw      原始日志 token
     * @param template 模板 token
     */
    public static Alignment align(List<String> raw, List<String> template) {
        int n = raw.size();
        int m = template.size();
        // 词法类型在进入 DP 前每个 token 只识别一次：
        // 原实现在 n*m 个单元格里各做约 10 次正则匹配，128x128 对齐约 32 万次/次。
        TokenType[] rawTypes = new TokenType[n];
        TokenType[] tplTypes = new TokenType[m];
        for (int i = 0; i < n; i++) rawTypes[i] = typeOf(raw.get(i));
        for (int j = 0; j < m; j++) tplTypes[j] = typeOf(template.get(j));
        double[][] dp = new double[n + 1][m + 1];
        byte[][] dir = new byte[n + 1][m + 1]; // 0 对角 1 删除(原始) 2 插入(模板)

        for (int i = 1; i <= n; i++) {
            dp[i][0] = i;
            dir[i][0] = 1;
        }
        for (int j = 1; j <= m; j++) {
            dp[0][j] = j;
            dir[0][j] = 2;
        }
        for (int i = 1; i <= n; i++) {
            for (int j = 1; j <= m; j++) {
                double sub = dp[i - 1][j - 1]
                        + cost(raw.get(i - 1), template.get(j - 1), rawTypes[i - 1], tplTypes[j - 1]);
                double del = dp[i - 1][j] + 1.0;
                double ins = dp[i][j - 1] + 1.0;
                double best = sub;
                byte d = 0;
                if (del < best) {
                    best = del;
                    d = 1;
                }
                if (ins < best) {
                    best = ins;
                    d = 2;
                }
                dp[i][j] = best;
                dir[i][j] = d;
            }
        }

        int[] rawToTemplate = new int[n];
        java.util.Arrays.fill(rawToTemplate, -1);
        int i = n;
        int j = m;
        while (i > 0 || j > 0) {
            byte d = dir[i][j];
            if (i > 0 && j > 0 && d == 0) {
                rawToTemplate[i - 1] = j - 1;
                i--;
                j--;
            } else if (i > 0 && (j == 0 || d == 1)) {
                i--;
            } else {
                j--;
            }
        }
        int max = Math.max(n, m);
        double similarity = max == 0 ? 0 : Math.max(0, 1.0 - dp[n][m] / max);
        return new Alignment(similarity, dp[n][m], rawToTemplate);
    }

    private static double cost(String left, String right) {
        return cost(left, right, typeOf(left), typeOf(right));
    }

    private static double cost(String left, String right, TokenType lt, TokenType rt) {
        if (left.equalsIgnoreCase(right)) {
            return 0;
        }
        if (lt == rt && isVariableToType(lt)) {
            return 0.25;
        }
        return 1.0;
    }

    private static boolean isVariableToType(TokenType type) {
        return type != TokenType.WORD && type != TokenType.PUNCT;
    }

    /** 对齐结果 */
    public record Alignment(double similarity, double cost, int[] rawToTemplate) {

        public int templateIndex(int rawIndex) {
            return rawIndex >= 0 && rawIndex < rawToTemplate.length ? rawToTemplate[rawIndex] : -1;
        }
    }
}
