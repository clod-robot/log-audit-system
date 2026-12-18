package com.audit.analyze.situation;

import com.audit.common.Result;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/** 态势感知大屏多维综合数据 */
@Tag(name = "态势感知", description = "日志 / 资产 / 告警 / 报表多维综合")
@RestController
@RequestMapping("/situation")
@RequiredArgsConstructor
public class SituationController {

    private final SituationService situationService;

    @Operation(summary = "全维度聚合（大屏一次加载）")
    @GetMapping("/all")
    public Result<Map<String, Object>> all() {
        return Result.ok(situationService.all());
    }

    @Operation(summary = "综合概览")
    @GetMapping("/overview")
    public Result<Map<String, Object>> overview() {
        return Result.ok(situationService.overview());
    }

    @Operation(summary = "日志留存状态")
    @GetMapping("/retention")
    public Result<Map<String, Object>> retention() {
        return Result.ok(situationService.retention());
    }

    @Operation(summary = "资产等保定级与生命周期分布")
    @GetMapping("/asset-level")
    public Result<Map<String, Object>> assetLevel() {
        Map<String, Object> m = new java.util.LinkedHashMap<>();
        m.put("levels", situationService.all().get("asset"));
        return Result.ok(m);
    }

    @Operation(summary = "告警处置与合规态势")
    @GetMapping("/alert-compliance")
    public Result<Map<String, Object>> alertCompliance() {
        Map<String, Object> m = new java.util.LinkedHashMap<>();
        Map<String, Object> all = situationService.all();
        m.put("alert", all.get("alert"));
        m.put("compliance", all.get("compliance"));
        m.put("report", all.get("report"));
        return Result.ok(m);
    }

    @Operation(summary = "资产风险 TOP10")
    @GetMapping("/top-risk-assets")
    public Result<Object> topRiskAssets() {
        return Result.ok(situationService.topRiskAssets());
    }
}
