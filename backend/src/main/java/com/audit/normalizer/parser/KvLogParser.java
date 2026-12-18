package com.audit.normalizer.parser;

import com.audit.normalizer.model.ParseContext;
import com.audit.normalizer.model.ParseResult;
import com.audit.normalizer.spi.LogParser;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 二级解析：key=value / key:value 文本（安全设备、中间件、业务系统最常见的私有格式）
 */
public final class KvLogParser implements LogParser {

    private static final Pattern PAIR = Pattern.compile(
            "([A-Za-z_\\u4e00-\\u9fa5][A-Za-z0-9_.\\-\\u4e00-\\u9fa5]{0,31})\\s*[=:]\\s*"
                    + "(\"[^\"]{0,256}\"|'[^']{0,256}'|[^\\s,;&|]{1,256})");
    private static final int MAX_FIELDS = 96;

    @Override
    public String name() {
        return "kv";
    }

    @Override
    public int order() {
        return 50;
    }

    @Override
    public double score(ParseContext context) {
        int pairs = countPairs(context.getTrimmed(), 5);
        if (pairs >= 4) {
            return 0.86;
        }
        if (pairs >= 2) {
            return 0.78;
        }
        return pairs == 1 ? 0.42 : 0;
    }

    @Override
    public ParseResult parse(ParseContext context) {
        String text = context.getTrimmed();
        Map<String, Object> fields = new LinkedHashMap<>();
        Matcher matcher = PAIR.matcher(text);
        int pairs = 0;
        while (matcher.find() && fields.size() < MAX_FIELDS) {
            String key = matcher.group(1);
            String value = ParserSupport.stripQuotes(matcher.group(2).trim());
            if (value.isEmpty()) {
                continue;
            }
            pairs++;
            fields.putIfAbsent(key, value);
        }
        if (fields.isEmpty()) {
            return null;
        }
        fields.putIfAbsent("message", text);
        double confidence = Math.min(0.9, 0.6 + pairs * 0.05);
        return ParseResult.of(name(), confidence, fields);
    }

    private static int countPairs(String text, int limit) {
        if (text == null || text.isEmpty()) {
            return 0;
        }
        String sample = text.length() > 4096 ? text.substring(0, 4096) : text;
        Matcher matcher = PAIR.matcher(sample);
        int count = 0;
        while (matcher.find() && count < limit) {
            count++;
        }
        return count;
    }
}
