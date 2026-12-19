package com.audit.compliance;

import com.audit.common.PageResult;
import com.audit.common.Result;
import com.audit.entity.ComplianceAssessment;
import com.audit.entity.ComplianceCheck;
import com.audit.entity.ComplianceStandard;
import com.audit.mapper.ComplianceCheckMapper;
import com.audit.mapper.ComplianceStandardMapper;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.*;

import java.util.*;

/** 合规管理：四大标准检查项与动态合规状态 */
@Tag(name = "合规管理", description = "等保2.0 / 网络安全法 / SOX / ISO27001 内置检查项与动态评估")
@RestController
@RequestMapping("/compliance")
@RequiredArgsConstructor
public class ComplianceController {

    private static final Set<String> CODES = Set.of("DJCP20", "CYBERLAW", "SOX", "ISO27001");

    private final ComplianceLoader loader;
    private final ComplianceEvaluator evaluator;
    private final ComplianceStandardMapper standardMapper;
    private final ComplianceCheckMapper checkMapper;

    @Operation(summary = "合规标准列表")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','SEC_ADMIN','AUDIT_ADMIN')")
    @GetMapping("/standards")
    public Result<List<Map<String, Object>>> standards() {
        List<ComplianceStandard> list = standardMapper.selectAllOrdered();
        List<Map<String, Object>> out = new ArrayList<>();
        for (ComplianceStandard s : list) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("standardCode", s.getStandardCode());
            m.put("standardName", s.getStandardName());
            m.put("shortName", s.getShortName());
            m.put("version", s.getVersion());
            m.put("description", s.getDescription());
            m.put("checkCount", checkMapper.countEnabledByStandard(s.getStandardCode()));
            out.add(m);
        }
        return Result.ok(out);
    }

    @Operation(summary = "全部标准动态合规态势")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','SEC_ADMIN','AUDIT_ADMIN')")
    @GetMapping("/overview")
    public Result<Map<String, Object>> overview() {
        return Result.ok(evaluator.overview());
    }

    @Operation(summary = "单标准动态评估")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','AUDIT_ADMIN')")
    @PostMapping("/evaluate")
    public Result<Map<String, Object>> evaluate(@RequestParam(required = false) String standardCode) {
        String code = standardCode == null || standardCode.isBlank() ? "DJCP20" : standardCode;
        if (!CODES.contains(code)) return Result.fail(400, "不支持的合规标准");
        return Result.ok(evaluator.evaluate(code, user()));
    }

    @Operation(summary = "检查项列表（可分页/按域筛选）")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','SEC_ADMIN','AUDIT_ADMIN')")
    @GetMapping("/checks")
    public Result<PageResult<ComplianceCheck>> checks(@RequestParam(defaultValue = "1") long page,
                                                      @RequestParam(defaultValue = "20") long size,
                                                      @RequestParam(required = false) String standardCode,
                                                      @RequestParam(required = false) String domain,
                                                      @RequestParam(required = false) String keyword) {
        long p = Math.max(1, page), s = Math.max(1, Math.min(size, 200));
        String std = standardCode != null && !standardCode.isBlank() && CODES.contains(standardCode)
                ? standardCode : null;
        String dom = domain != null && !domain.isBlank() ? domain : null;
        String kw = keyword == null || keyword.isBlank()
                ? null : (keyword.length() > 64 ? keyword.substring(0, 64) : keyword);
        long offset = (p - 1) * s;
        List<ComplianceCheck> list = checkMapper.searchPage(offset, s, std, dom, kw);
        long total = checkMapper.countSearchPage(std, dom, kw);
        return Result.ok(PageResult.of(list, total, p, s));
    }

    @Operation(summary = "评估历史（合规趋势）")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','SEC_ADMIN','AUDIT_ADMIN')")
    @GetMapping("/history")
    public Result<List<ComplianceAssessment>> history(@RequestParam(required = false) String standardCode,
                                                      @RequestParam(defaultValue = "20") int limit) {
        if (standardCode != null && !standardCode.isBlank() && !CODES.contains(standardCode)) {
            return Result.fail(400, "不支持的合规标准");
        }
        return Result.ok(evaluator.history(standardCode, limit));
    }

    @Operation(summary = "重新装载内置标准与检查项")
    @PreAuthorize("hasAnyRole('ADMIN','SEC_ADMIN')")
    @PostMapping("/reload")
    public Result<Integer> reload() {
        return Result.ok(loader.loadIfEmpty());
    }

    @Operation(summary = "合规控制域列表")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','SEC_ADMIN','AUDIT_ADMIN')")
    @GetMapping("/domains")
    public Result<List<String>> domains(@RequestParam(required = false) String standardCode) {
        String std = standardCode != null && !standardCode.isBlank() && CODES.contains(standardCode)
                ? standardCode : null;
        return Result.ok(checkMapper.selectDomains(std));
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
