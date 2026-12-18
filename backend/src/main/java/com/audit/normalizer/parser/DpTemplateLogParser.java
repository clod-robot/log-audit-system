package com.audit.normalizer.parser;

import com.audit.normalizer.dp.TemplateLibrary;
import com.audit.normalizer.model.ParseContext;
import com.audit.normalizer.model.ParseResult;
import com.audit.normalizer.spi.LogParser;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 四级解析：动态规划模板对齐（未知格式兜底）
 *
 * <p>与模板库中已学习模板做加权编辑距离对齐，提取变量槽位。
 * 不负责学习新模板（由引擎在无高置信度解析结果时统一学习并加水印）。</p>
 */
public final class DpTemplateLogParser implements LogParser {

    private final TemplateLibrary library;

    public DpTemplateLogParser(TemplateLibrary library) {
        this.library = library;
    }

    @Override
    public String name() {
        return "dp-template";
    }

    @Override
    public int order() {
        return 90;
    }

    @Override
    public double score(ParseContext context) {
        // 仅对 token 数足够的文本兜底，过短文本交给 raw 留存
        return context.tokens().size() >= 4 ? 0.18 : 0;
    }

    @Override
    public ParseResult parse(ParseContext context) {
        TemplateLibrary.Match match = library.match(context.getRaw());
        if (match == null) {
            return null;
        }
        Map<String, Object> fields = new LinkedHashMap<>(match.fields());
        fields.put("message", context.getRaw());
        fields.put("template_id", match.template().id());
        double confidence = Math.min(0.82, 0.4 + 0.5 * match.similarity());
        ParseResult result = ParseResult.of(name(), confidence, fields);
        result.setLogType("template");
        return result;
    }
}
