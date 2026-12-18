package com.audit.controller;

import com.audit.common.Result;
import com.audit.service.DashboardService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

/**
 * 可视化大屏数据控制器
 */
@Tag(name = "可视化大屏", description = "实时总览数据")
@RestController
@RequestMapping("/dashboard")
@RequiredArgsConstructor
public class DashboardController {

    private static final int MAX_TREND_HOURS = 168;

    private final DashboardService dashboardService;

    @Operation(summary = "总览统计")
    @GetMapping("/overview")
    public Result<Map<String, Object>> overview() {
        return Result.ok(dashboardService.overview());
    }

    @Operation(summary = "日志趋势")
    @GetMapping("/trend")
    public Result<Map<String, Object>> trend(@RequestParam(defaultValue = "24") int hours) {
        // 限制范围，避免超大 hours 构造海量时间桶耗尽内存
        int safeHours = Math.max(1, Math.min(hours, MAX_TREND_HOURS));
        return Result.ok(dashboardService.logTrend(safeHours));
    }

    @Operation(summary = "威胁等级分布")
    @GetMapping("/distribution")
    public Result<Map<String, Object>> distribution() {
        return Result.ok(Map.of("distribution", dashboardService.attackDistribution()));
    }

    @Operation(summary = "告警类型 TOP10")
    @GetMapping("/attack-types")
    public Result<Map<String, Object>> attackTypes() {
        return Result.ok(Map.of("attackTypes", dashboardService.alertTypeDistribution()));
    }

    @Operation(summary = "攻击来源国家 TOP8")
    @GetMapping("/geo")
    public Result<Map<String, Object>> geo() {
        return Result.ok(Map.of("geo", dashboardService.geoDistribution()));
    }
}
