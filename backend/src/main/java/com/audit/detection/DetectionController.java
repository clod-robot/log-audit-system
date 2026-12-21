package com.audit.detection;

import com.audit.common.Result;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * 检测工程控制器（R2）：Sigma 规则子集导入 + 规则历史回测（dry-run）。
 */
@Tag(name = "检测工程", description = "Sigma 规则导入、规则回测（只读 dry-run）")
@RestController
@RequestMapping("/detection")
@RequiredArgsConstructor
public class DetectionController {

    private static final int MAX_CONTENT_CHARS = 1_000_000;

    private final SigmaImportService sigmaImportService;
    private final RuleBacktestService backtestService;

    @Operation(summary = "导入 Sigma 规则子集（支持 --- 多文档；dryRun=true 仅预览；单条失败不影响其他条目）")
    @PreAuthorize("hasAnyRole('ADMIN','SEC_ADMIN')")
    @PostMapping("/sigma/import")
    public Result<Map<String, Object>> sigmaImport(@RequestBody Map<String, Object> body) {
        String content = body.get("content") == null ? null : String.valueOf(body.get("content"));
        if (content == null || content.isBlank()) {
            return Result.fail(400, "content 不能为空");
        }
        if (content.length() > MAX_CONTENT_CHARS) {
            return Result.fail(400, "content 超过 1MB 上限");
        }
        boolean dryRun = bool(body.get("dryRun"), false);
        boolean enabled = bool(body.get("enabled"), true);
        return Result.ok(sigmaImportService.importRules(content, dryRun, enabled));
    }

    @Operation(summary = "规则回测（给定 ruleId 或临时的 conditionExpr/ruleType/threshold/timeWindow，对历史日志只读评估）")
    @PreAuthorize("hasAnyRole('ADMIN','SEC_ADMIN','AUDITOR','AUDIT_ADMIN')")
    @PostMapping("/backtest")
    public Result<Map<String, Object>> backtest(@RequestBody Map<String, Object> body) {
        return Result.ok(backtestService.backtest(body == null ? Map.of() : body));
    }

    private static boolean bool(Object o, boolean def) {
        if (o == null) return def;
        if (o instanceof Boolean b) return b;
        String s = String.valueOf(o).trim();
        return "true".equalsIgnoreCase(s) || "1".equals(s);
    }
}
