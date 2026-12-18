package com.audit.analyze.forensic;

import com.audit.common.PageResult;
import com.audit.common.Result;
import com.audit.entity.AuditLog;
import com.audit.entity.ForensicQuery;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.Principal;
import java.util.List;
import java.util.Map;

/**
 * 事件溯源调查控制器
 */
@Tag(name = "事件溯源", description = "日志原文保留 / 200+ 条件组合检索 / CSV 取证导出 / 事件时间轴")
@RestController
@RequestMapping("/forensic")
@RequiredArgsConstructor
public class ForensicController {

    private static final long MAX_PAGE = 200;

    private final ForensicService forensicService;

    @Operation(summary = "组合检索（200+ 维度）")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','OPERATOR','AUDIT_ADMIN')")
    @PostMapping("/search")
    public Result<Map<String, Object>> search(@RequestBody Map<String, Object> query,
                                              @RequestParam(defaultValue = "1") long page,
                                              @RequestParam(defaultValue = "20") long size) {
        long safePage = Math.max(1, page);
        long safeSize = Math.max(1, Math.min(size, MAX_PAGE));
        return Result.ok(forensicService.search(query, safePage, safeSize));
    }

    @Operation(summary = "日志原文详情")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','OPERATOR','AUDIT_ADMIN')")
    @GetMapping("/raw/{id}")
    public Result<AuditLog> raw(@PathVariable Long id) {
        // 安全修复：单条原文同样过数据范围校验，防止按 id 枚举越权
        return Result.ok(forensicService.rawById(id));
    }

    @Operation(summary = "事件时间轴")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','OPERATOR','AUDIT_ADMIN')")
    @PostMapping("/timeline")
    public Result<java.util.List<AuditLog>> timeline(@RequestBody Map<String, Object> query) {
        return Result.ok(forensicService.timeline(query));
    }

    @Operation(summary = "CSV 取证导出")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','AUDIT_ADMIN')")
    @PostMapping("/export")
    public ResponseEntity<byte[]> export(@RequestBody Map<String, Object> payload) {
        Object query = payload.get("query") == null ? payload : payload.get("query");
        Object limit = payload.get("limit");
        byte[] csv = forensicService.exportCsv(castQuery(query), limit == null ? 10000 : Math.min(10000, intOf(limit)));
        String filename = "forensic-export-" + System.currentTimeMillis() + ".csv";
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION,
                        "attachment; filename=\"" + URLEncoder.encode(filename, StandardCharsets.UTF_8) + "\"")
                .contentType(MediaType.parseMediaType("text/csv;charset=UTF-8"))
                .body(csv);
    }

    @Operation(summary = "保存检索条件")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','OPERATOR','AUDIT_ADMIN')")
    @PostMapping("/history")
    public Result<ForensicQuery> saveHistory(@RequestBody Map<String, Object> payload, Principal principal) {
        return Result.ok(forensicService.saveQuery(payload, principal == null ? null : principal.getName()));
    }

    @Operation(summary = "检索历史")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','OPERATOR','AUDIT_ADMIN')")
    @GetMapping("/history")
    public Result<PageResult<ForensicQuery>> history(@RequestParam(defaultValue = "1") long page,
                                                     @RequestParam(defaultValue = "20") long size) {
        long safePage = Math.max(1, page);
        long safeSize = Math.max(1, Math.min(size, MAX_PAGE));
        Map<String, Object> p = forensicService.history(safePage, safeSize);
        @SuppressWarnings("unchecked")
        List<ForensicQuery> records = (List<ForensicQuery>) p.get("list");
        long total = ((Number) p.get("total")).longValue();
        return Result.ok(PageResult.of(records, total, safePage, safeSize));
    }

    @Operation(summary = "删除检索历史")
    @PreAuthorize("hasRole('ADMIN')")
    @DeleteMapping("/history/{id}")
    public Result<Void> deleteHistory(@PathVariable Long id) {
        return forensicService.deleteHistory(id) ? Result.ok() : Result.fail(404, "记录不存在");
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> castQuery(Object o) {
        return o instanceof Map<?, ?> m ? (Map<String, Object>) m : Map.of();
    }

    private static int intOf(Object o) {
        try { return Integer.parseInt(String.valueOf(o)); } catch (Exception e) { return 10000; }
    }
}
