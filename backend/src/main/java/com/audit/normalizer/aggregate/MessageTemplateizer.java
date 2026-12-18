package com.audit.normalizer.aggregate;

/**
 * 【算法】日志消息模板化（Log Template Extraction）
 *
 * <p>把日志正文中的「变量」替换为占位符，得到稳定模板，用于重复日志聚合与聚类。
 * 典型效果：</p>
 * <pre>
 *   Failed password for root from 10.0.0.8 port 5522 ssh2
 *   Failed password for root from 10.0.0.9 port 5523 ssh2
 *   -> Failed password for root from &lt;IP&gt; port &lt;NUM&gt; ssh2
 * </pre>
 *
 * <p>实现为单次 O(n) 字符扫描 + 按空白切词，不使用正则，避免海量日志下的回溯与对象分配；
 * 输出长度设上限，防止超长报文拖慢指纹计算。</p>
 *
 * <p>设计模式：无状态工具（策略被 {@link LogAggregator} 复用），线程安全。</p>
 */
public final class MessageTemplateizer {

    /** 模板最大长度：超出直接截断，保证哈希与缓存 key 稳定可控 */
    private static final int MAX_TEMPLATE = 400;

    private MessageTemplateizer() {
    }

    /**
     * 生成消息模板：IP / 时间戳 / 数字 / 十六进制 / UUID / MAC 归一为占位符，
     * 其余词内数字替换为 '#'，从而实现「同结构不同取值」的日志归并。
     */
    public static String template(String message) {
        if (message == null || message.isEmpty()) {
            return "";
        }
        StringBuilder out = new StringBuilder(Math.min(message.length(), MAX_TEMPLATE));
        int i = 0;
        int n = message.length();
        while (i < n && out.length() < MAX_TEMPLATE) {
            char c = message.charAt(i);
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                // 连续空白折叠为单空格，避免排版差异导致模板不同
                if (out.length() > 0 && out.charAt(out.length() - 1) != ' ') {
                    out.append(' ');
                }
                i++;
                continue;
            }
            int start = i;
            while (i < n) {
                char ch = message.charAt(i);
                if (ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r') {
                    break;
                }
                i++;
            }
            appendToken(out, message, start, i);
        }
        // 去掉尾部空格
        int len = out.length();
        while (len > 0 && out.charAt(len - 1) == ' ') {
            len--;
        }
        out.setLength(len);
        return out.toString();
    }

    private static void appendToken(StringBuilder out, String text, int start, int end) {
        int len = end - start;
        if (isIpv4(text, start, end)) {
            out.append("<IP>");
            return;
        }
        if (len >= 6 && isIpv6(text, start, end)) {
            out.append("<IP>");
            return;
        }
        if (len == 36 && isUuid(text, start, end)) {
            out.append("<UUID>");
            return;
        }
        if ((len == 17) && (isMac(text, start, end, ':' ) || isMac(text, start, end, '-'))) {
            out.append("<MAC>");
            return;
        }
        if (isTimestamp(text, start, end)) {
            out.append("<TS>");
            return;
        }
        if (isHexLike(text, start, end)) {
            out.append("<HEX>");
            return;
        }
        if (isNumber(text, start, end)) {
            out.append("<NUM>");
            return;
        }
        // 普通词：保留字母结构，词内数字串替换为 '#'
        if (len == 1 && (out.length() == 0 || out.charAt(out.length() - 1) == ' ')) {
            // 单字符标点/符号原样保留
            out.append(text, start, end);
            return;
        }
        // 普通词：扫描内嵌 MAC/IP，其余数字折叠为 '#'，保留字母结构。
        // 设备日志常用 apmac=CC-D8-1F-5E-EE-7C;host=... 这类无空格 KV，
        // 若只做数字-># 会保留 MAC 字母差异，导致同结构日志无法聚合。
        int i = start;
        while (i < end) {
            if (i + 17 <= end && (isMac(text, i, i + 17, ':') || isMac(text, i, i + 17, '-'))) {
                out.append("<MAC>");
                i += 17;
                continue;
            }
            int ipEnd = embeddedIpv4End(text, i, end);
            if (ipEnd > i) {
                out.append("<IP>");
                i = ipEnd;
                continue;
            }
            char ch = text.charAt(i++);
            if (ch >= '0' && ch <= '9') {
                if (out.length() > 0 && out.charAt(out.length() - 1) != '#') {
                    out.append('#');
                }
            } else {
                out.append(ch);
            }
        }
    }

    /** token 内嵌 IPv4 的结束位置（无内嵌返回 -1） */
    private static int embeddedIpv4End(String text, int start, int end) {
        int dots = 0;
        int j = start;
        while (j < end) {
            char c = text.charAt(j);
            if (c >= '0' && c <= '9') {
                j++;
            } else if (c == '.' && j > start && j + 1 < end && text.charAt(j + 1) >= '0'
                    && text.charAt(j + 1) <= '9') {
                dots++;
                j++;
                if (dots > 3) return -1;
            } else {
                break;
            }
        }
        return dots == 3 && j > start ? j : -1;
    }

    private static boolean isIpv4(String s, int start, int end) {
        int dots = 0;
        int part = 0;
        boolean digit = false;
        for (int i = start; i < end; i++) {
            char c = s.charAt(i);
            if (c == '.') {
                if (!digit || part > 255) {
                    return false;
                }
                dots++;
                part = 0;
                digit = false;
            } else if (c >= '0' && c <= '9') {
                part = part * 10 + (c - '0');
                digit = true;
            } else {
                return false;
            }
        }
        return dots == 3 && digit && part <= 255;
    }

    private static boolean isIpv6(String s, int start, int end) {
        int colons = 0;
        for (int i = start; i < end; i++) {
            char c = s.charAt(i);
            if (c == ':') {
                colons++;
            } else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == '.')) {
                return false;
            }
        }
        return colons >= 2;
    }

    private static boolean isUuid(String s, int start, int end) {
        for (int i = start; i < end; i++) {
            char c = s.charAt(i);
            int pos = i - start;
            if (pos == 8 || pos == 13 || pos == 18 || pos == 23) {
                if (c != '-') {
                    return false;
                }
            } else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
                return false;
            }
        }
        return true;
    }

    private static boolean isMac(String s, int start, int end, char sep) {
        for (int i = start; i < end; i++) {
            char c = s.charAt(i);
            int pos = i - start;
            if (pos % 3 == 2) {
                if (c != sep) {
                    return false;
                }
            } else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
                return false;
            }
        }
        return true;
    }

    private static boolean isTimestamp(String s, int start, int end) {
        int digits = 0;
        int dashes = 0;
        int colons = 0;
        boolean hasT = false;
        for (int i = start; i < end; i++) {
            char c = s.charAt(i);
            if (c >= '0' && c <= '9') {
                digits++;
            } else if (c == '-') {
                dashes++;
            } else if (c == ':') {
                colons++;
            } else if (c == 'T') {
                hasT = true;
            } else if (c != '.' && c != 'Z' && c != '+' && c != '/') {
                return false;
            }
        }
        return digits >= 6 && (colons >= 1 || (dashes >= 2 && hasT));
    }

    private static boolean isHexLike(String s, int start, int end) {
        int len = end - start;
        boolean digit = false;
        boolean hex = false;
        for (int i = start; i < end; i++) {
            char c = s.charAt(i);
            if (c >= '0' && c <= '9') {
                digit = true;
            } else if ((c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
                hex = true;
            } else if (c == 'x' || c == 'X') {
                continue;
            } else {
                return false;
            }
        }
        return len >= 8 && digit && hex;
    }

    private static boolean isNumber(String s, int start, int end) {
        boolean digit = false;
        for (int i = start; i < end; i++) {
            char c = s.charAt(i);
            if (c >= '0' && c <= '9') {
                digit = true;
            } else if (c != '.' && c != ',' && c != '-' && c != '+') {
                return false;
            }
        }
        return digit;
    }
}
