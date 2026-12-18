package com.audit.controller;

import com.audit.common.Result;
import com.audit.concurrent.BatchFlushWorker;
import com.audit.concurrent.ThreadPoolManager;
import com.audit.storage.TieredStorageService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

/**
 * 分层存储与性能监控控制器
 */
@Tag(name = "存储与性能", description = "分层存储/生命周期/并发监控")
@PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN')")
@RestController
@RequestMapping("/storage")
@RequiredArgsConstructor
public class StorageController {

    private final TieredStorageService storageService;
    private final ThreadPoolManager poolManager;
    private final BatchFlushWorker flushWorker;

    @Operation(summary = "分层配置总览")
    @GetMapping("/overview")
    public Result<Map<String, Object>> overview() {
        return Result.ok(storageService.overview());
    }

    @Operation(summary = "生成 ES ILM 生命周期策略")
    @GetMapping("/ilm-policy")
    public Result<String> ilmPolicy() {
        return Result.ok(storageService.generateIlmPolicy());
    }

    @Operation(summary = "成本节省模拟")
    @GetMapping("/cost")
    public Result<Map<String, Object>> cost(@RequestParam(defaultValue = "1000000000") long docs) {
        // 负数/超大值会导致成本为负或浮点溢出，此处收敛到合理区间
        long safeDocs = Math.max(0, Math.min(docs, 200_000_000_000L));
        return Result.ok(storageService.costSimulation(safeDocs));
    }

    @Operation(summary = "线程池监控")
    @GetMapping("/threads")
    public Result<Map<String, Object>> threads() {
        return Result.ok(poolManager.metrics());
    }

    @Operation(summary = "写入缓冲监控")
    @GetMapping("/buffer")
    public Result<Map<String, Object>> buffer() {
        return Result.ok(flushWorker.metrics());
    }
}
