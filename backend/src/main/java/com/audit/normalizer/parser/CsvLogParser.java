package com.audit.normalizer.parser;

import com.audit.normalizer.model.ParseContext;
import com.audit.normalizer.model.ParseResult;
import com.audit.normalizer.spi.LogParser;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * 三级解析：CSV / TSV 定界文本（数据库审计、堡垒机导出、业务系统日志）
 *
 * <p>无表头时按词法猜测时间/IP 列，其余列保留 field_N，保证数据不丢失。</p>
 */
public final class CsvLogParser implements LogParser {

    private static final Pattern IPV4 = Pattern.compile("\\d{1,3}(?:\\.\\d{1,3}){3}");
    private static final Pattern TIME = Pattern.compile(
            "\\d{4}-\\d{2}-\\d{2}[ T]\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?");

    @Override
    public String name() {
        return "csv";
    }

    @Override
    public int order() {
        return 60;
    }

    @Override
    public double score(ParseContext context) {
        String text = context.getTrimmed();
        if (text.indexOf('\n') >= 0 || text.length() < 20) {
            return 0;
        }
        int tabs = count(text, '\t');
        int commas = count(text, ',');
        int semicolons = count(text, ';');
        int max = Math.max(tabs, Math.max(commas, semicolons));
        return max >= 5 ? 0.45 : 0;
    }

    @Override
    public ParseResult parse(ParseContext context) {
        String text = context.getTrimmed();
        char delimiter = detectDelimiter(text);
        if (delimiter == 0) {
            return null;
        }
        List<String> columns = split(text, delimiter);
        if (columns.size() < 6) {
            return null;
        }
        Map<String, Object> fields = new LinkedHashMap<>();
        boolean sourceIpSet = false;
        for (int i = 0; i < columns.size() && fields.size() < 64; i++) {
            String value = columns.get(i).trim();
            if (value.isEmpty()) {
                continue;
            }
            if (i == 0 && TIME.matcher(value).find()) {
                fields.put("log_time", value);
            } else if (IPV4.matcher(value).matches() && !sourceIpSet) {
                fields.put("source_ip", value);
                sourceIpSet = true;
            } else if (IPV4.matcher(value).matches()) {
                fields.putIfAbsent("dest_ip", value);
            } else {
                fields.put("field_" + (i + 1), value);
            }
        }
        if (fields.size() < 3) {
            return null;
        }
        fields.put("message", text);
        fields.put("event_category", "delimited");
        return ParseResult.of(name(), 0.55, fields);
    }

    private static char detectDelimiter(String text) {
        int tabs = count(text, '\t');
        int commas = count(text, ',');
        int semicolons = count(text, ';');
        int max = Math.max(tabs, Math.max(commas, semicolons));
        if (max < 5) {
            return 0;
        }
        if (max == tabs) {
            return '\t';
        }
        return max == commas ? ',' : ';';
    }

    private static int count(String text, char c) {
        int count = 0;
        int limit = Math.min(text.length(), 2048);
        for (int i = 0; i < limit; i++) {
            if (text.charAt(i) == c) {
                count++;
            }
        }
        return count;
    }

    /** 支持双引号包裹与 "" 转义 */
    private static List<String> split(String line, char delimiter) {
        List<String> columns = new ArrayList<>(16);
        StringBuilder current = new StringBuilder();
        boolean quoted = false;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (c == '"') {
                if (quoted && i + 1 < line.length() && line.charAt(i + 1) == '"') {
                    current.append('"');
                    i++;
                } else {
                    quoted = !quoted;
                }
            } else if (c == delimiter && !quoted) {
                columns.add(current.toString());
                current.setLength(0);
            } else {
                current.append(c);
            }
        }
        columns.add(current.toString());
        return columns;
    }
}
