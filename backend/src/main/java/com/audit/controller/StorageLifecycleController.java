package com.audit.controller;

import com.audit.common.PageResult;
import com.audit.common.Result;
import com.audit.entity.LogArchiveManifest;
import com.audit.storage.lifecycle.StorageLifecycleService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.LocalDate;
import java.util.List;
import java.util.Map;

/**
 * 全生命周期存储管理接口（仅管理员）
 *
 * <p>覆盖：压缩归档、哈希链校验、FTP/NFS 备份、留存清理、容量监控与在线扩容。</p>
 */
@Tag(name = "存储生命周期")
@RestController
@RequestMapping("/storage/lifecycle")
@RequiredArgsConstructor
@PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN')")
public class StorageLifecycleController {

    private final StorageLifecycleService lifecycleService;

    @Operation(summary = "生命周期总览")
    @GetMapping("/status")
    public Result<Map<String, Object>> status() {
        return Result.ok(lifecycleService.status());
    }

    @Operation(summary = "归档清单分页")
    @GetMapping("/archives")
    public Result<PageResult<LogArchiveManifest>> archives(
            @RequestParam(defaultValue = "1") int page,
            @RequestParam(defaultValue = "20") int size,
            @RequestParam(required = false) String status) {
        return Result.ok(lifecycleService.archives(page, size, status));
    }

    @Operation(summary = "归档指定日期（默认昨天）")
    @PostMapping("/archive")
    public Result<Map<String, Object>> archive(
            @RequestParam(required = false)
            @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate date) {
        return Result.ok(lifecycleService.archiveDate(date == null ? LocalDate.now().minusDays(1) : date));
    }

    @Operation(summary = "全量校验归档哈希链")
    @PostMapping("/verify")
    public Result<Map<String, Object>> verifyAll() {
        return Result.ok(lifecycleService.verifyAll());
    }

    @Operation(summary = "校验单个归档")
    @PostMapping("/verify/{archiveId}")
    public Result<Map<String, Object>> verify(@PathVariable String archiveId) {
        return Result.ok(lifecycleService.verify(archiveId));
    }

    @Operation(summary = "全量增量备份")
    @PostMapping("/backup")
    public Result<Map<String, Object>> backupAll() {
        return Result.ok(lifecycleService.backupAll());
    }

    @Operation(summary = "备份单个归档")
    @PostMapping("/backup/{archiveId}")
    public Result<Map<String, Object>> backup(@PathVariable String archiveId) {
        return Result.ok(lifecycleService.backup(archiveId));
    }

    @Operation(summary = "清理超过留存期的归档")
    @PostMapping("/retention/purge")
    public Result<Map<String, Object>> purge() {
        return Result.ok(lifecycleService.purgeExpired());
    }

    @Operation(summary = "容量监控")
    @GetMapping("/capacity")
    public Result<Map<String, Object>> capacity() {
        return Result.ok(lifecycleService.capacity());
    }

    @Operation(summary = "在线扩容：追加存储卷")
    @PostMapping("/capacity/volumes")
    public Result<Map<String, Object>> addVolume(@RequestParam String path) {
        return Result.ok(lifecycleService.addVolume(path));
    }

    @Operation(summary = "解压读取归档（取证）")
    @GetMapping("/archives/{archiveId}/restore")
    public Result<List<Map<String, Object>>> restore(@PathVariable String archiveId,
                                                     @RequestParam(defaultValue = "100") int limit) {
        try {
            return Result.ok(lifecycleService.restore(archiveId, limit));
        } catch (Exception e) {
            return Result.fail("读取归档失败: " + e.getMessage());
        }
    }
}
