package com.audit.ueba;

import com.audit.common.PageResult;
import com.audit.common.Result;
import com.audit.entity.EntityRiskSnapshot;
import com.audit.entity.UebaModel;
import com.audit.entity.UebaModelState;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

/**
 * UEBA 与实体风险控制器（R3）：实体风险榜 / 因子明细 / 风险总览 / 手动重算 / 模型训练与审计。
 */
@Tag(name = "UEBA 实体风险", description = "实体风险分（告警/IOC/行为/响应/传播）、行为模型训练与审计")
@RestController
@RequestMapping("/ueba")
@RequiredArgsConstructor
public class UebaController {

    private static final String READ_ROLES = "hasAnyRole('ADMIN','SEC_ADMIN','AUDITOR','AUDIT_ADMIN')";
    private static final String WRITE_ROLES = "hasAnyRole('ADMIN','SEC_ADMIN')";

    private final EntityRiskService riskService;
    private final UebaModelService modelService;
    private final UebaProperties props;

    @Operation(summary = "实体风险榜分页（可按实体类型/最低分/关键词过滤，按风险分倒序）")
    @PreAuthorize(READ_ROLES)
    @GetMapping("/risk/entities")
    public Result<PageResult<EntityRiskSnapshot>> entities(@RequestParam(defaultValue = "1") long page,
                                                           @RequestParam(defaultValue = "20") long size,
                                                           @RequestParam(required = false) String entityType,
                                                           @RequestParam(required = false) Integer minScore,
                                                           @RequestParam(required = false) String keyword) {
        return Result.ok(riskService.page(entityType, minScore, keyword, page, size));
    }

    @Operation(summary = "实体风险 TOP N")
    @PreAuthorize(READ_ROLES)
    @GetMapping("/risk/top")
    public Result<List<EntityRiskSnapshot>> top(@RequestParam(required = false) String entityType,
                                                @RequestParam(defaultValue = "10") int limit) {
        return Result.ok(riskService.top(entityType, limit));
    }

    @Operation(summary = "实体风险因子明细（快照 + 权重与贡献因子）")
    @PreAuthorize(READ_ROLES)
    @GetMapping("/risk/detail")
    public Result<Map<String, Object>> detail(@RequestParam String entityType,
                                              @RequestParam String entityValue) {
        Map<String, Object> d = riskService.detail(entityType, entityValue);
        return d == null ? Result.fail(404, "实体风险快照不存在") : Result.ok(d);
    }

    @Operation(summary = "实体风险总览（各等级实体数、类型分布、最近计算时间与参数）")
    @PreAuthorize(READ_ROLES)
    @GetMapping("/risk/summary")
    public Result<Map<String, Object>> summary() {
        return Result.ok(riskService.summary());
    }

    @Operation(summary = "手动触发实体风险快照重算（同步）")
    @PreAuthorize(WRITE_ROLES)
    @PostMapping("/risk/recalc")
    public Result<Map<String, Object>> recalc() {
        if (!props.isEnabled()) return Result.fail(400, "UEBA 已关闭（audit.ueba.enabled=false）");
        return Result.ok(riskService.recalc());
    }

    @Operation(summary = "UEBA 行为模型列表（状态/参数/版本/训练人）")
    @PreAuthorize(READ_ROLES)
    @GetMapping("/models")
    public Result<List<UebaModel>> models() {
        return Result.ok(modelService.listModels());
    }

    @Operation(summary = "手动触发全部 UEBA 行为模型训练（版本 +1，参数落库可审计）")
    @PreAuthorize(WRITE_ROLES)
    @PostMapping("/models/train")
    public Result<List<Map<String, Object>>> train() {
        if (!props.isEnabled()) return Result.fail(400, "UEBA 已关闭（audit.ueba.enabled=false）");
        return Result.ok(modelService.trainAll(operator()));
    }

    @Operation(summary = "启用/停用某个 UEBA 行为模型")
    @PreAuthorize(WRITE_ROLES)
    @PutMapping("/models/{code}/toggle")
    public Result<UebaModel> toggle(@PathVariable String code, @RequestParam Boolean enabled) {
        if (enabled == null) return Result.fail(400, "缺少 enabled");
        UebaModel m = modelService.toggle(code, enabled);
        return m == null ? Result.fail(404, "模型不存在") : Result.ok(m);
    }

    @Operation(summary = "模型状态分页（基线参数 / 首次出现关系 / 稀有统计，审计用）")
    @PreAuthorize(READ_ROLES)
    @GetMapping("/models/{code}/states")
    public Result<PageResult<UebaModelState>> states(@PathVariable String code,
                                                     @RequestParam(defaultValue = "1") long page,
                                                     @RequestParam(defaultValue = "20") long size,
                                                     @RequestParam(required = false) String keyword) {
        return Result.ok(modelService.states(code, keyword, page, size));
    }

    private static String operator() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        return auth == null ? "unknown" : auth.getName();
    }
}
