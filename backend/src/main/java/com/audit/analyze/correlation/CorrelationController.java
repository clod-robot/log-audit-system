package com.audit.analyze.correlation;

import com.audit.common.PageResult;
import com.audit.common.Result;
import com.audit.entity.EventChain;
import com.audit.mapper.EventChainMapper;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.time.LocalDateTime;
import java.util.*;

/**
 * 关联分析控制器：跨设备事件链查询 / 手动分析 / 链路明细
 */
@Tag(name = "关联分析", description = "多维度跨设备事件链还原")
@RestController
@RequestMapping("/correlation")
@RequiredArgsConstructor
public class CorrelationController {

    private static final long MAX_PAGE_SIZE = 200;
    private static final ObjectMapper JSON = new ObjectMapper();

    private final EventChainMapper chainMapper;
    private final CorrelationService correlationService;

    @Operation(summary = "分页查询事件链")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','AUDIT_ADMIN')")
    @GetMapping("/chains")
    public Result<PageResult<EventChain>> chains(@RequestParam(defaultValue = "1") long page,
                                                 @RequestParam(defaultValue = "20") long size,
                                                 @RequestParam(required = false) String dimension,
                                                 @RequestParam(required = false) String keyword,
                                                 @RequestParam(required = false) Integer minLevel) {
        long safePage = Math.max(1, page);
        long safeSize = Math.max(1, Math.min(size, MAX_PAGE_SIZE));
        if (dimension != null && !dimension.isBlank()) {
            if (!Set.of("SOURCE_IP", "USER_NAME", "DEST_IP").contains(dimension)) {
                return Result.fail(400, "dimension 仅支持 SOURCE_IP/USER_NAME/DEST_IP");
            }
        } else {
            dimension = null;
        }
        Integer safeMinLevel = (minLevel != null && minLevel >= 1 && minLevel <= 5) ? minLevel : null;
        String kw = keyword == null || keyword.isBlank() ? null
                : (keyword.length() > 64 ? keyword.substring(0, 64) : keyword.trim());
        if (kw != null && kw.isEmpty()) kw = null;
        long offset = (safePage - 1) * safeSize;
        List<EventChain> records = chainMapper.selectPageChains(dimension, safeMinLevel, kw, offset, safeSize);
        // 列表页不回传大 JSON 明细，减小响应体
        records.forEach(c -> c.setChainJson(null));
        long total = chainMapper.countChains(dimension, safeMinLevel, kw);
        return Result.ok(PageResult.of(records, total, safePage, safeSize));
    }

    @Operation(summary = "事件链明细（含时间轴节点）")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','AUDIT_ADMIN')")
    @GetMapping("/chains/{id}")
    public Result<Map<String, Object>> chainDetail(@PathVariable Long id) {
        EventChain chain = chainMapper.selectById(id);
        if (chain == null) return Result.fail(404, "事件链不存在");
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("chain", chain);
        try {
            JsonNode node = JSON.readTree(chain.getChainJson() == null ? "{}" : chain.getChainJson());
            result.put("nodes", node.hasNonNull("nodes") ? node.get("nodes") : List.of());
        } catch (Exception e) {
            result.put("nodes", List.of());
        }
        chain.setChainJson(null);
        return Result.ok(result);
    }

    @Operation(summary = "手动触发关联分析（回溯最近 N 小时）")
    @PreAuthorize("hasRole('ADMIN')")
    @PostMapping("/analyze")
    public Result<Integer> analyze(@RequestParam(defaultValue = "1") int hours) {
        return Result.ok(correlationService.analyze(hours));
    }

    @Operation(summary = "关联分析统计")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','AUDIT_ADMIN')")
    @GetMapping("/statistics")
    public Result<Map<String, Object>> statistics() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("total", chainMapper.countAll());
        m.put("highRisk", chainMapper.countByMinRisk(80));
        m.put("multiDevice", chainMapper.countByMinDevices(3));
        m.put("last24h", chainMapper.countCreatedSince(LocalDateTime.now().minusHours(24)));
        m.put("lastAnalyzed", LocalDateTime.now().minusMinutes(10).withNano(0).toString());
        return Result.ok(m);
    }
}
