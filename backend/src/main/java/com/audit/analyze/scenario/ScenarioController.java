package com.audit.analyze.scenario;

import com.audit.common.PageResult;
import com.audit.common.Result;
import com.audit.entity.SecurityRule;
import com.audit.entity.SecurityScenario;
import com.audit.mapper.SecurityScenarioMapper;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Set;

/**
 * 预置安全场景控制器
 */
@Tag(name = "安全场景", description = "5大类50+预置安全分析场景与CIS最佳实践规则")
@RestController
@RequestMapping("/scenario")
@RequiredArgsConstructor
public class ScenarioController {

    private static final long MAX_PAGE_SIZE = 200;
    private static final Set<String> CATEGORIES = Set.of("非法访问", "可疑入侵", "病毒爆发", "设备异常", "弱点攻击");

    private final SecurityScenarioMapper scenarioMapper;
    private final ScenarioService scenarioService;

    @Operation(summary = "分页查询安全场景")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','SEC_ADMIN','AUDIT_ADMIN')")
    @GetMapping("/list")
    public Result<PageResult<SecurityScenario>> list(@RequestParam(defaultValue = "1") long page,
                                                     @RequestParam(defaultValue = "20") long size,
                                                     @RequestParam(required = false) String category,
                                                     @RequestParam(required = false) String keyword) {
        long safePage = Math.max(1, page);
        long safeSize = Math.max(1, Math.min(size, MAX_PAGE_SIZE));
        if (category != null && !category.isBlank()) {
            if (!CATEGORIES.contains(category)) {
                return Result.fail(400, "场景分类仅支持：非法访问/可疑入侵/病毒爆发/设备异常/弱点攻击");
            }
        } else {
            category = null;
        }
        String kw = keyword == null || keyword.isBlank() ? null
                : (keyword.length() > 64 ? keyword.substring(0, 64) : keyword.trim());
        if (kw != null && kw.isEmpty()) kw = null;
        long offset = (safePage - 1) * safeSize;
        List<SecurityScenario> records = scenarioMapper.selectPageScenarios(category, kw, offset, safeSize);
        long total = scenarioMapper.countScenarios(category, kw);
        return Result.ok(PageResult.of(records, total, safePage, safeSize));
    }

    @Operation(summary = "场景总览统计")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','SEC_ADMIN','AUDIT_ADMIN')")
    @GetMapping("/overview")
    public Result<java.util.Map<String, Object>> overview() {
        return Result.ok(scenarioService.overview());
    }

    @Operation(summary = "场景启用/停用（联动映射规则）")
    @PreAuthorize("hasAnyRole('ADMIN','SEC_ADMIN')")
    @PutMapping("/toggle/{code}")
    public Result<Void> toggle(@PathVariable String code, @RequestParam Integer enabled) {
        if (enabled == null || (enabled != 0 && enabled != 1)) {
            return Result.fail(400, "enabled 仅允许 0 或 1");
        }
        boolean ok = scenarioService.toggle(code, enabled == 1);
        if (!ok) return Result.fail(404, "场景不存在");
        return Result.ok();
    }

    @Operation(summary = "CIS 最佳实践规则分页查询")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','SEC_ADMIN','AUDIT_ADMIN')")
    @GetMapping("/cis")
    public Result<PageResult<SecurityRule>> cisRules(@RequestParam(defaultValue = "1") long page,
                                                     @RequestParam(defaultValue = "20") long size,
                                                     @RequestParam(required = false) String keyword,
                                                     @RequestParam(required = false) Integer enabled) {
        long safePage = Math.max(1, page);
        long safeSize = Math.max(1, Math.min(size, MAX_PAGE_SIZE));
        Integer safeEnabled = (enabled != null && (enabled == 0 || enabled == 1)) ? enabled : null;
        String kw = keyword == null || keyword.isBlank() ? null
                : (keyword.length() > 64 ? keyword.substring(0, 64) : keyword.trim());
        if (kw != null && kw.isEmpty()) kw = null;
        long offset = (safePage - 1) * safeSize;
        List<SecurityRule> records = scenarioMapper.selectCisRules(kw, safeEnabled, offset, safeSize);
        long total = scenarioMapper.countCisRules(kw, safeEnabled);
        return Result.ok(PageResult.of(records, total, safePage, safeSize));
    }

    @Operation(summary = "重新加载预置场景与 CIS 规则")
    @PreAuthorize("hasAnyRole('ADMIN','SEC_ADMIN')")
    @PostMapping("/reload")
    public Result<String> reload() {
        scenarioService.init();
        return Result.ok("已触发重新加载（幂等，已存在的数据不会重复插入）");
    }
}
