package com.audit.controller;

import com.audit.collector.core.LogNormalizer;
import com.audit.collector.entity.CollectDatasource;
import com.audit.collector.model.NormalizedLogEvent;
import com.audit.common.Result;
import com.audit.normalizer.core.DimensionDictionary;
import com.audit.normalizer.core.NormalizationEngine;
import com.audit.normalizer.aggregate.LogAggregator;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 日志范式化管理接口（仅管理员）
 *
 * <p>提供维度字典、解析统计与在线试解析，便于运维验证厂商日志的接入效果。</p>
 */
@Tag(name = "日志范式化")
@RestController
@RequestMapping("/normalize")
@PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN')")
@RequiredArgsConstructor
public class NormalizationController {

    private final NormalizationEngine engine = NormalizationEngine.getInstance();
    /** 重复日志聚合运行指标 */
    private final LogAggregator logAggregator;

    @Operation(summary = "范式化运行统计")
    @GetMapping("/stats")
    public Result<Map<String, Object>> stats() {
        Map<String, Object> result = engine.stats();
        result.put("aggregation", logAggregator.stats());
        return Result.ok(result);
    }

    @Operation(summary = "维度字典")
    @GetMapping("/dimensions")
    public Result<Map<String, Object>> dimensions(@RequestParam(required = false) String category) {
        Map<String, Object> result = DimensionDictionary.overview();
        List<DimensionDictionary.Dimension> dimensions = DimensionDictionary.all().stream()
                .filter(d -> category == null || category.isBlank() || category.equals(d.category()))
                .map(d -> d)
                .toList();
        result.put("dimensions", dimensions.stream().map(d -> {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("name", d.name());
            item.put("category", d.category());
            item.put("type", d.type());
            item.put("aliasCount", d.aliases().size());
            return item;
        }).toList());
        return Result.ok(result);
    }

    @Operation(summary = "在线试解析")
    @PostMapping("/test")
    public Result<Map<String, Object>> test(@RequestBody Map<String, Object> body) {
        String raw = body.get("raw") == null ? null : String.valueOf(body.get("raw"));
        if (raw == null || raw.isBlank()) {
            return Result.fail("raw 不能为空");
        }
        CollectDatasource ds = new CollectDatasource();
        ds.setSourceName(body.get("datasource") == null ? "在线试解析" : String.valueOf(body.get("datasource")));
        ds.setProtocol(body.get("protocol") == null ? "HTTP" : String.valueOf(body.get("protocol")));
        String sourceIp = body.get("sourceIp") == null ? null : String.valueOf(body.get("sourceIp"));

        NormalizedLogEvent event = LogNormalizer.normalize(raw, ds, sourceIp);
        if (event == null) {
            return Result.fail("日志为空，无法解析");
        }
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("parseStatus", event.getParseStatus());
        result.put("parserName", event.getParserName());
        result.put("watermark", event.getWatermark());
        result.put("logType", event.getLogType());
        result.put("logTime", event.getLogTime());
        result.put("sourceIp", event.getSourceIp());
        result.put("destIp", event.getDestIp());
        result.put("sourcePort", event.getSourcePort());
        result.put("destPort", event.getDestPort());
        result.put("protocol", event.getProtocol());
        result.put("userName", event.getUserName());
        result.put("hostName", event.getHostName());
        result.put("eventName", event.getEventName());
        result.put("eventCategory", event.getEventCategory());
        result.put("threatLevel", event.getThreatLevel());
        result.put("message", event.getMessage());
        result.put("dimensions", event.getDimensions());
        result.put("attributeCount", event.getAttributes() == null ? 0 : event.getAttributes().size());
        return Result.ok(result);
    }
}
