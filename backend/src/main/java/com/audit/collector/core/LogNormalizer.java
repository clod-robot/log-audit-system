package com.audit.collector.core;

import com.audit.collector.entity.CollectDatasource;
import com.audit.collector.model.NormalizedLogEvent;
import com.audit.normalizer.core.NormalizationEngine;

import java.time.LocalDateTime;
import java.util.Map;

/**
 * 日志归一化门面（保持既有调用签名不变）
 *
 * <p>实际解析能力已下沉到 {@link NormalizationEngine}：多级解析责任链、
 * 200+ 维度字典、DP 模板对齐与未识别日志水印。此处仅做静态门面适配，
 * 避免改动采集适配器、HTTP 接入、Agent 上报等既有调用点。</p>
 */
public final class LogNormalizer {

    private LogNormalizer() {
    }

    /** 通用归一化入口 */
    public static NormalizedLogEvent normalize(String raw, CollectDatasource ds, String sourceIp) {
        return NormalizationEngine.getInstance().normalize(raw, ds, sourceIp);
    }

    /** 结构化 Map（HTTP JSON / JDBC 行 / Agent 上报 / 云日志）转统一事件 */
    public static NormalizedLogEvent fromMap(Map<String, Object> map, CollectDatasource ds, String sourceIp,
                                             String rawFallback) {
        return NormalizationEngine.getInstance().fromMap(map, ds, sourceIp, rawFallback);
    }

    /** key=value 串解析（含中文日志中的等号分隔字段） */
    public static NormalizedLogEvent fromKeyValue(String text, CollectDatasource ds, String sourceIp) {
        return NormalizationEngine.getInstance().fromKeyValue(text, ds, sourceIp);
    }

    /** 时间解析（兼容旧调用） */
    public static LocalDateTime time(Object value) {
        return NormalizationEngine.time(value);
    }
}
