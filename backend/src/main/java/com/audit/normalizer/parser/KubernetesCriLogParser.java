package com.audit.normalizer.parser;

import com.audit.normalizer.model.ParseContext;
import com.audit.normalizer.model.ParseResult;
import com.audit.normalizer.spi.LogParser;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 【策略】Kubernetes / containerd CRI 日志
 *
 * <pre>
 *   2016-10-06T00:17:09.669794202Z stdout F 2026-10-06 00:17:09 INFO started
 *   stdout F partial line without timestamp
 * </pre>
 */
public final class KubernetesCriLogParser implements LogParser {

    private static final Pattern FULL = Pattern.compile(
            "^(\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?Z?)\\s+(stdout|stderr)\\s+([A-Za-z])\\s(.*)$",
            Pattern.DOTALL);
    private static final Pattern PARTIAL = Pattern.compile(
            "^(stdout|stderr)\\s+([A-Za-z])\\s(.*)$", Pattern.DOTALL);

    @Override
    public String name() {
        return "k8s-cri";
    }

    @Override
    public int order() {
        return 18;
    }

    @Override
    public double score(ParseContext context) {
        String text = context.getTrimmed();
        if (text.length() < 8 || text.length() > 65536) {
            return 0;
        }
        if (FULL.matcher(text).matches()) {
            return 0.93;
        }
        return PARTIAL.matcher(text).matches() && text.length() > 4 ? 0.5 : 0;
    }

    @Override
    public ParseResult parse(ParseContext context) {
        String text = context.getTrimmed();
        Matcher full = FULL.matcher(text);
        String time = null;
        String stream;
        String flag;
        String body;
        double confidence;
        if (full.matches()) {
            time = full.group(1);
            stream = full.group(2);
            flag = full.group(3);
            body = full.group(4);
            confidence = 0.93;
        } else {
            Matcher partial = PARTIAL.matcher(text);
            if (!partial.matches()) {
                return null;
            }
            stream = partial.group(1);
            flag = partial.group(2);
            body = partial.group(3);
            confidence = 0.5;
        }
        Map<String, Object> fields = new LinkedHashMap<>();
        fields.put("message", body);
        fields.put("raw_message", text);
        fields.put("container_stream", stream);
        fields.put("container_flag", flag);
        fields.put("event_category", "容器");
        if (time != null) {
            fields.put("log_time", NormalizationTime.tryParse(time));
        }
        if ("stderr".equals(stream)) {
            fields.put("threat_level", 3);
        }
        ParseResult result = ParseResult.of(name(), confidence, fields);
        result.setLogType("container");
        return result;
    }
}
