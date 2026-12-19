package com.audit.report;

import com.audit.common.PageResult;
import com.audit.common.Result;
import com.audit.entity.ReportRecord;
import com.audit.report.PdfFontUnavailableException;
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
import java.util.Map;

/** 报表中心：1000+ 预置模板检索、生成、PDF/Word 导出与历史 */
@Tag(name = "报表中心", description = "1080 个预置报表模板与 PDF/Word 导出")
@RestController
@RequestMapping("/reports/catalog")
@RequiredArgsConstructor
public class ReportCatalogController {

    private final ReportDataService dataService;
    private final PdfReportGenerator pdfGenerator;
    private final WordReportGenerator wordGenerator;

    @Operation(summary = "模板筛选维度")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','OPERATOR','AUDIT_ADMIN')")
    @GetMapping("/facets")
    public Result<Map<String, Object>> facets() {
        return Result.ok(Map.of(
                "standards", ReportTemplateLoader.STANDARDS,
                "types", ReportTemplateLoader.TYPES,
                "periods", ReportTemplateLoader.PERIODS,
                "scopes", ReportTemplateLoader.SCOPES));
    }

    @Operation(summary = "分页检索模板")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','OPERATOR','AUDIT_ADMIN')")
    @GetMapping
    public Result<PageResult<?>> catalog(@RequestParam(defaultValue = "1") long page,
                                         @RequestParam(defaultValue = "20") long size,
                                         @RequestParam(required = false) String standardCode,
                                         @RequestParam(required = false) String reportType,
                                         @RequestParam(required = false) String period,
                                         @RequestParam(required = false) String scope,
                                         @RequestParam(required = false) String keyword) {
        return Result.ok(dataService.catalog(page, size, standardCode, reportType, period, scope, keyword));
    }

    @Operation(summary = "生成报表数据")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR')")
    @PostMapping("/generate")
    public Result<Map<String, Object>> generate(@RequestBody Map<String, String> body) {
        try {
            return Result.ok(dataService.generate(body.get("templateCode"), body.get("startTime"),
                    body.get("endTime"), user()));
        } catch (IllegalArgumentException e) {
            return Result.fail(400, e.getMessage());
        }
    }

    @Operation(summary = "导出 PDF")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR')")
    @PostMapping("/export/pdf")
    public ResponseEntity<?> exportPdf(@RequestBody Map<String, String> body) {
        Map<String, Object> report;
        try {
            report = dataService.generate(body.get("templateCode"), body.get("startTime"), body.get("endTime"), user());
        } catch (IllegalArgumentException e) {
            return bad(e.getMessage());
        }
        String name = str(report.get("templateName"));
        try {
            byte[] pdf = pdfGenerator.generate(name, report);
            dataService.recordExport(str(report.get("templateCode")), "PDF", report, user());
            return bytes(pdf, MediaType.APPLICATION_PDF, safeName(name) + ".pdf");
        } catch (PdfFontUnavailableException e) {
            return ResponseEntity.status(503).contentType(MediaType.APPLICATION_JSON)
                    .body(Result.fail(503, e.getMessage()));
        } catch (Exception e) {
            return bad("PDF 生成失败：" + e.getMessage());
        }
    }

    @Operation(summary = "导出 Word(.docx)")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR')")
    @PostMapping("/export/word")
    public ResponseEntity<?> exportWord(@RequestBody Map<String, String> body) {
        Map<String, Object> report;
        try {
            report = dataService.generate(body.get("templateCode"), body.get("startTime"), body.get("endTime"), user());
        } catch (IllegalArgumentException e) {
            return bad(e.getMessage());
        }
        String name = str(report.get("templateName"));
        try {
            byte[] docx = wordGenerator.generate(name, report);
            dataService.recordExport(str(report.get("templateCode")), "WORD", report, user());
            return bytes(docx, MediaType.parseMediaType("application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
                    safeName(name) + ".docx");
        } catch (Exception e) {
            return bad("Word 生成失败：" + e.getMessage());
        }
    }

    @Operation(summary = "报表生成/导出历史")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','OPERATOR','AUDIT_ADMIN')")
    @GetMapping("/records")
    public Result<PageResult<ReportRecord>> records(@RequestParam(defaultValue = "1") long page,
                                               @RequestParam(defaultValue = "20") long size) {
        return Result.ok(dataService.records(page, size));
    }

    private static ResponseEntity<byte[]> bytes(byte[] data, MediaType type, String filename) {
        String enc = URLEncoder.encode(filename, StandardCharsets.UTF_8).replace("+", "%20");
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename*=UTF-8''" + enc)
                .contentType(type)
                .body(data);
    }

    private static ResponseEntity<?> bad(String msg) {
        return ResponseEntity.status(400).contentType(MediaType.APPLICATION_JSON).body(Result.fail(400, msg));
    }

    private static String str(Object o) { return o == null ? "" : String.valueOf(o); }
    private static String safeName(String s) {
        return s.replaceAll("[\\\\/:*?\"<>|\\r\\n]", "_").substring(0, Math.min(s.length(), 80));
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
