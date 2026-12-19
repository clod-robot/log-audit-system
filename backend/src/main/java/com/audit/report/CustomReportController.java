package com.audit.report;

import com.audit.common.Result;
import com.audit.entity.CustomReport;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.*;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** 自定义报表设计器：字段字典 / 保存 / 预览 / 导出 */
@Tag(name = "自定义报表", description = "灵活定制统计维度、指标与过滤条件")
@RestController
@RequestMapping("/custom-reports")
@RequiredArgsConstructor
public class CustomReportController {

    private final CustomReportService service;
    private final WordReportGenerator wordGenerator;
    private static final ObjectMapper JSON = new ObjectMapper();

    @Operation(summary = "可用字段、指标与图表字典")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','OPERATOR','AUDIT_ADMIN')")
    @GetMapping("/dictionary")
    public Result<Map<String, Object>> dictionary() {
        return Result.ok(service.dictionary());
    }

    @Operation(summary = "自定义报表列表")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','OPERATOR','AUDIT_ADMIN')")
    @GetMapping("/list")
    public Result<List<CustomReport>> list(@RequestParam(required = false) String keyword) {
        return Result.ok(service.list(keyword));
    }

    @Operation(summary = "保存自定义报表")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR')")
    @PostMapping("/save")
    public Result<CustomReport> save(@RequestBody Map<String, Object> body) {
        try {
            CustomReport r = JSON.convertValue(body, CustomReport.class);
            return Result.ok(service.save(r, user()));
        } catch (IllegalArgumentException e) {
            return Result.fail(400, e.getMessage());
        }
    }

    @Operation(summary = "启用/停用")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR')")
    @PutMapping("/toggle/{id}")
    public Result<Void> toggle(@PathVariable Long id, @RequestParam int enabled) {
        if (enabled != 0 && enabled != 1) return Result.fail(400, "enabled 仅允许 0 或 1");
        service.toggle(id, enabled);
        return Result.ok();
    }

    @Operation(summary = "删除")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR')")
    @DeleteMapping("/{id}")
    public Result<Void> remove(@PathVariable Long id) {
        service.remove(id);
        return Result.ok();
    }

    @Operation(summary = "预览执行（支持传 id 或临时定义）")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','OPERATOR')")
    @PostMapping("/run")
    public Result<Map<String, Object>> run(@RequestBody Map<String, Object> body) {
        try {
            return Result.ok(service.run(resolve(body)));
        } catch (IllegalArgumentException e) {
            return Result.fail(400, e.getMessage());
        }
    }

    @Operation(summary = "导出 CSV")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR')")
    @PostMapping("/export/csv")
    public ResponseEntity<?> exportCsv(@RequestBody Map<String, Object> body) {
        try {
            CustomReport def = resolve(body);
            return bytes(service.exportCsv(def), MediaType.parseMediaType("text/csv;charset=UTF-8"),
                    safe(def.getReportName()) + ".csv");
        } catch (IllegalArgumentException e) {
            return bad(e.getMessage());
        }
    }

    @Operation(summary = "导出 Word")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR')")
    @PostMapping("/export/word")
    public ResponseEntity<?> exportWord(@RequestBody Map<String, Object> body) {
        try {
            CustomReport def = resolve(body);
            Map<String, Object> r = service.run(def);
            @SuppressWarnings("unchecked")
            List<String> cols = (List<String>) r.get("columns");
            @SuppressWarnings("unchecked")
            List<String> names = (List<String>) r.get("columnNames");
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> rows = (List<Map<String, Object>>) r.get("rows");
            byte[] data = wordGenerator.generateTable(def.getReportName(), names == null ? cols : names, rows,
                    "数据来源：" + def.getDatasource() + "；记录数：" + r.get("total"));
            return bytes(data, MediaType.parseMediaType("application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
                    safe(def.getReportName()) + ".docx");
        } catch (IllegalArgumentException e) {
            return bad(e.getMessage());
        }
    }

    private CustomReport resolve(Map<String, Object> body) {
        Object id = body.get("id");
        if (id != null) {
            // 仅用 id 定位，过滤条件可在请求体中覆盖
            CustomReport saved = service.list(null).stream().filter(r -> String.valueOf(r.getId()).equals(String.valueOf(id)))
                    .findFirst().orElseThrow(() -> new IllegalArgumentException("自定义报表不存在"));
            if (body.containsKey("filtersJson")) saved.setFiltersJson(String.valueOf(body.get("filtersJson")));
            return saved;
        }
        CustomReport r = JSON.convertValue(body, CustomReport.class);
        if (r.getReportName() == null || r.getReportName().isBlank()) r.setReportName("临时统计报表");
        return r;
    }

    private static ResponseEntity<byte[]> bytes(byte[] data, MediaType type, String name) {
        String enc = URLEncoder.encode(name, StandardCharsets.UTF_8).replace("+", "%20");
        return ResponseEntity.ok().header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename*=UTF-8''" + enc)
                .contentType(type).body(data);
    }

    private static ResponseEntity<?> bad(String msg) {
        return ResponseEntity.status(400).contentType(MediaType.APPLICATION_JSON).body(Result.fail(400, msg));
    }

    private static String safe(String s) {
        String v = s == null ? "报表" : s.replaceAll("[\\\\/:*?\"<>|\\r\\n]", "_");
        return v.substring(0, Math.min(v.length(), 80));
    }

    private static String user() {
        try {
            return SecurityContextHolder.getContext().getAuthentication() == null ? "system"
                    : SecurityContextHolder.getContext().getAuthentication().getName();
        } catch (Exception e) {
            return "system";
        }
    }
}
