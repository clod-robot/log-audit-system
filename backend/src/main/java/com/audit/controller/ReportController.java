package com.audit.controller;

import com.audit.common.Result;
import com.audit.report.PdfFontUnavailableException;
import com.audit.report.PdfReportGenerator;
import com.audit.service.ReportService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 合规报表控制器
 */
@Tag(name = "报表管理", description = "合规报表与审计报告")
@RestController
@RequestMapping("/reports")
@RequiredArgsConstructor
public class ReportController {

    private static final Set<String> CODES = Set.of(
            "DJCP20", "DJCP20-NET", "DJCP20-HOST", "DJCP20-DB", "WEEKLY", "MONTHLY", "INCIDENT");

    private final ReportService reportService;
    private final PdfReportGenerator pdfReportGenerator;

    @Operation(summary = "报表模板列表")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','OPERATOR','AUDIT_ADMIN')")
    @GetMapping("/templates")
    public Result<List<Map<String, Object>>> templates() {
        return Result.ok(reportService.templates());
    }

    @Operation(summary = "生成报表")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','AUDIT_ADMIN')")
    @PostMapping("/generate")
    public Result<Map<String, Object>> generate(@RequestBody Map<String, String> body) {
        String error = validate(body);
        if (error != null) {
            return Result.fail(400, error);
        }
        return Result.ok(reportService.generate(body.get("templateCode"), body.get("startTime"), body.get("endTime")));
    }

    @Operation(summary = "导出报表 PDF（服务端生成）")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','AUDIT_ADMIN')")
    @PostMapping("/export")
    public ResponseEntity<?> exportPdf(@RequestBody Map<String, String> body) {
        String error = validate(body);
        if (error != null) {
            return ResponseEntity.status(400).contentType(MediaType.APPLICATION_JSON)
                    .body(Result.fail(400, error));
        }
        String code = body.get("templateCode");
        Map<String, Object> report = reportService.generate(code, body.get("startTime"), body.get("endTime"));
        String templateName = reportService.templates().stream()
                .filter(t -> code.equals(t.get("code")))
                .map(t -> String.valueOf(t.get("name")))
                .findFirst()
                .orElse("安全审计报告");
        try {
            byte[] pdf = pdfReportGenerator.generate(templateName, report);
            return ResponseEntity.ok()
                    .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + code + ".pdf\"")
                    .contentType(MediaType.APPLICATION_PDF)
                    .body(pdf);
        } catch (PdfFontUnavailableException e) {
            return ResponseEntity.status(503).contentType(MediaType.APPLICATION_JSON)
                    .body(Result.fail(503, e.getMessage()));
        }
    }

    /** 模板白名单 + 时间格式校验，返回错误信息，合法返回 null */
    private static String validate(Map<String, String> body) {
        String code = body.get("templateCode");
        if (code == null || !CODES.contains(code)) {
            return "报表模板不存在";
        }
        String start = body.get("startTime");
        String end = body.get("endTime");
        if ((start != null && !start.isBlank() && !isValidTime(start))
                || (end != null && !end.isBlank() && !isValidTime(end))) {
            return "时间格式非法，应为 yyyy-MM-dd 或 yyyy-MM-dd HH:mm:ss";
        }
        return null;
    }

    private static boolean isValidTime(String v) {
        return v.matches("^\\d{4}-\\d{2}-\\d{2}([ T]\\d{2}:\\d{2}(:\\d{2})?)?$");
    }
}
