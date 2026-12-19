package com.audit.collector.controller;

import com.audit.collector.cloud.CloudDiscoveryService;
import com.audit.collector.cloud.CloudProductCatalog;
import com.audit.collector.entity.CollectRule;
import com.audit.collector.mapper.CollectRuleMapper;
import com.audit.collector.model.RuleScope;
import com.audit.common.PageResult;
import com.audit.common.Result;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 自动化采集编排规则：三种资源匹配模式（全部资源/实例过滤/属性过滤）与手动触发发现。
 */
@Tag(name = "采集编排规则", description = "云资源自动发现与自动建源")
@RestController
@RequestMapping("/collect/rules")
@RequiredArgsConstructor
public class CollectRuleController {

    private static final long MAX_PAGE_SIZE = 200;

    private final CollectRuleMapper ruleMapper;
    private final CloudDiscoveryService discoveryService;

    @Operation(summary = "分页查询规则")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','SYS_ADMIN')")
    @GetMapping("/page")
    public Result<PageResult<CollectRule>> page(@RequestParam(defaultValue = "1") long page,
                                                @RequestParam(defaultValue = "20") long size,
                                                @RequestParam(required = false) String keyword,
                                                @RequestParam(required = false) Long cloudAccountId) {
        long safePage = Math.max(1, page);
        long safeSize = Math.max(1, Math.min(size, MAX_PAGE_SIZE));
        long offset = Math.max(0, (safePage - 1) * safeSize);
        String kw = keyword == null || keyword.isBlank() ? null
                : (keyword.length() > 100 ? keyword.substring(0, 100) : keyword);
        long total = ruleMapper.countSearch(kw, cloudAccountId);
        List<CollectRule> records = total == 0
                ? List.of()
                : ruleMapper.searchPage(kw, cloudAccountId, offset, safeSize);
        return Result.ok(PageResult.of(records, total, safePage, safeSize));
    }

    @Operation(summary = "保存规则")
    @PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN')")
    @PostMapping("/save")
    public Result<CollectRule> save(@RequestBody CollectRule rule) {
        String error = validate(rule);
        if (error != null) {
            return Result.fail(400, error);
        }
        if (rule.getId() == null) {
            rule.setEnabled(rule.getEnabled() == null ? 1 : rule.getEnabled());
            rule.setAutoCreate(rule.getAutoCreate() == null ? 1 : rule.getAutoCreate());
            rule.setProtocol(rule.getProtocol() == null ? "CLOUD_LOG" : rule.getProtocol());
            rule.setIntervalSec(rule.getIntervalSec() == null ? 300 : Math.max(60, rule.getIntervalSec()));
            ruleMapper.insert(rule);
        } else {
            ruleMapper.updateById(rule);
        }
        return Result.ok(ruleMapper.selectById(rule.getId()));
    }

    @Operation(summary = "删除规则")
    @PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN')")
    @DeleteMapping("/{id}")
    public Result<Void> delete(@PathVariable Long id) {
        ruleMapper.deleteById(id);
        return Result.ok();
    }

    @Operation(summary = "立即执行发现")
    @PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN')")
    @PostMapping("/{id}/run")
    public Result<CloudDiscoveryService.RunResult> run(@PathVariable Long id) {
        try {
            return Result.ok(discoveryService.runRule(id));
        } catch (Exception e) {
            return Result.fail(500, e.getMessage());
        }
    }

    @Operation(summary = "云产品目录（30+ 云产品）")
    @GetMapping("/products")
    public Result<List<Map<String, Object>>> products() {
        List<Map<String, Object>> list = new ArrayList<>();
        for (CloudProductCatalog.Product p : CloudProductCatalog.all()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("code", p.code());
            m.put("name", p.name());
            m.put("category", p.category());
            m.put("logService", p.logService());
            m.put("providers", p.specs().keySet());
            list.add(m);
        }
        return Result.ok(list);
    }

    private String validate(CollectRule rule) {
        if (rule.getRuleName() == null || rule.getRuleName().isBlank()) {
            return "规则名称不能为空";
        }
        if (rule.getCloudAccountId() == null) {
            return "请选择云账号";
        }
        CloudProductCatalog.Product product = CloudProductCatalog.get(rule.getProductCode());
        if (product == null) {
            return "云产品编码非法";
        }
        RuleScope scope = RuleScope.of(rule.getScopeType());
        if (scope == RuleScope.INSTANCE_FILTER
                && (rule.getInstanceIds() == null || rule.getInstanceIds().isBlank())) {
            return "实例过滤模式需填写实例 ID 列表";
        }
        if (scope == RuleScope.ATTRIBUTE_FILTER) {
            if (rule.getAttributeFilter() == null || rule.getAttributeFilter().isBlank()) {
                return "属性过滤模式需填写过滤条件 JSON";
            }
            try {
                new com.fasterxml.jackson.databind.ObjectMapper().readTree(rule.getAttributeFilter());
            } catch (Exception e) {
                return "属性过滤条件不是合法 JSON";
            }
        }
        if (rule.getAttributeFilter() != null && rule.getAttributeFilter().length() > 4000) {
            return "属性过滤条件过长";
        }
        if (rule.getInstanceIds() != null && rule.getInstanceIds().length() > 8000) {
            return "实例 ID 列表过长";
        }
        return null;
    }
}
