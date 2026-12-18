package com.audit.normalizer.model;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 单个解析器的输出：字段集合 + 置信度。
 *
 * <p>解析器只负责“把原始文本拆成键值”，不直接构造业务实体，
 * 便于责任链合并、置信度比较和单元测试。</p>
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class ParseResult {

    /** 解析器名称，如 json / cef / syslog / grok-sshd / dp-template */
    private String parserName;

    /** 置信度 0~1 */
    private double confidence;

    /** 解析出的原始字段（键为日志原始字段名，后续由维度字典归一） */
    private Map<String, Object> fields;

    /** 解析器补充的日志类型（如 cef / leef / syslog） */
    private String logType;

    /** 覆盖消息正文（为空时由字段中的 message/raw 决定） */
    private String message;

    public static ParseResult of(String parserName, double confidence, Map<String, Object> fields) {
        return ParseResult.builder()
                .parserName(parserName)
                .confidence(confidence)
                .fields(fields == null ? new LinkedHashMap<>() : fields)
                .build();
    }

    public Map<String, Object> safeFields() {
        if (fields == null) {
            fields = new LinkedHashMap<>();
        }
        return fields;
    }
}
