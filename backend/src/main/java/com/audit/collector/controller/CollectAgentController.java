package com.audit.collector.controller;

import com.audit.collector.agent.AgentService;
import com.audit.collector.entity.CollectAgent;
import com.audit.collector.mapper.CollectAgentMapper;
import com.audit.common.PageResult;
import com.audit.common.Result;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

/**
 * Agent 节点管理（管理端）：列表、重置令牌、删除。
 */
@Tag(name = "Agent 管理", description = "Agent 节点管理")
@RestController
@RequestMapping("/collect/agents")
@RequiredArgsConstructor
public class CollectAgentController {

    private static final long MAX_PAGE_SIZE = 200;

    private final CollectAgentMapper agentMapper;
    private final AgentService agentService;

    @Operation(summary = "Agent 分页")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','SYS_ADMIN')")
    @GetMapping("/page")
    public Result<PageResult<CollectAgent>> page(@RequestParam(defaultValue = "1") long page,
                                                 @RequestParam(defaultValue = "20") long size,
                                                 @RequestParam(required = false) String keyword,
                                                 @RequestParam(required = false) Integer status) {
        long safePage = Math.max(1, page);
        long safeSize = Math.max(1, Math.min(size, MAX_PAGE_SIZE));
        long offset = Math.max(0, (safePage - 1) * safeSize);
        String kw = keyword == null || keyword.isBlank() ? null
                : (keyword.length() > 100 ? keyword.substring(0, 100) : keyword);
        long total = agentMapper.countSearch(kw, status);
        List<CollectAgent> records = total == 0
                ? List.of()
                : agentMapper.searchPage(kw, status, offset, safeSize);
        records.forEach(a -> a.setTokenHash(a.getTokenHash() == null ? null : "******"));
        return Result.ok(PageResult.of(records, total, safePage, safeSize));
    }

    @Operation(summary = "重置 Agent 令牌（明文仅返回一次）")
    @PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN')")
    @PostMapping("/{id}/token")
    public Result<Map<String, String>> resetToken(@PathVariable Long id) {
        try {
            return Result.ok(Map.of("token", agentService.rotateToken(id)));
        } catch (IllegalArgumentException e) {
            return Result.fail(404, e.getMessage());
        }
    }

    @Operation(summary = "删除 Agent")
    @PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN')")
    @DeleteMapping("/{id}")
    public Result<Void> delete(@PathVariable Long id) {
        agentMapper.deleteById(id);
        return Result.ok();
    }
}
