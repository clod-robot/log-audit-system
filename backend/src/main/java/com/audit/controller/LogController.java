package com.audit.controller;

import com.audit.common.PageResult;
import com.audit.common.Result;
import com.audit.entity.AuditLog;
import com.audit.service.LogService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.Map;

/**
 * 日志检索控制器
 */
@Tag(name = "日志管理", description = "日志检索与查询")
@RestController
@RequestMapping("/logs")
@RequiredArgsConstructor
public class LogController {

    private static final long MAX_PAGE_SIZE = 200;

    private final LogService logService;

    @Operation(summary = "多条件组合检索日志")
    @PostMapping("/search")
    public Result<PageResult<AuditLog>> search(@RequestBody Map<String, Object> query,
                                                @RequestParam(defaultValue = "1") long page,
                                                @RequestParam(defaultValue = "20") long size) {
        return Result.ok(logService.search(query, safePage(page), safeSize(size)));
    }

    @Operation(summary = "查询日志详情")
    @GetMapping("/{id}")
    public Result<AuditLog> detail(@PathVariable Long id) {
        AuditLog log = logService.getById(id);
        return log == null ? Result.fail(404, "日志不存在") : Result.ok(log);
    }

    @Operation(summary = "日志字段聚合统计")
    @GetMapping("/aggregate")
    public Result<Map<String, Object>> aggregate() {
        // 生产环境下推 ES terms 聚合
        return Result.ok(new HashMap<>());
    }

    private static long safePage(long page) {
        return Math.max(1, page);
    }

    private static long safeSize(long size) {
        return Math.max(1, Math.min(size, MAX_PAGE_SIZE));
    }
}
