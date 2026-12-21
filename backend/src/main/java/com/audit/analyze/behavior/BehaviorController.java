package com.audit.analyze.behavior;

import com.audit.common.PageResult;
import com.audit.common.Result;
import com.audit.entity.BehaviorAnomaly;
import com.audit.entity.BehaviorBaseline;
import com.audit.mapper.BehaviorAnomalyMapper;
import com.audit.mapper.BehaviorBaselineMapper;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 异常行为识别控制器：基线查询 / 异常事件 / 手动训练 / 处置
 */
@Tag(name = "异常行为识别", description = "用户与系统行为基线建模，主动发现偏离正常模式的异常行为")
@RestController
@RequestMapping("/behavior")
@RequiredArgsConstructor
public class BehaviorController {

    private static final long MAX_PAGE_SIZE = 200;
    private static final Set<String> DIMENSIONS = Set.of("LOGIN_HOUR", "LOGIN_IP", "OP_FREQ", "TRAFFIC",
            "PEER_GROUP", "SEASONAL_EWMA", "FIRST_SEEN", "RARE_COMBO");
    private static final String DIMENSION_HINT =
            "LOGIN_HOUR/LOGIN_IP/OP_FREQ/TRAFFIC/PEER_GROUP/SEASONAL_EWMA/FIRST_SEEN/RARE_COMBO";
    private static final Set<String> SUBJECT_TYPES = Set.of("USER", "ASSET");

    private final BehaviorBaselineMapper baselineMapper;
    private final BehaviorAnomalyMapper anomalyMapper;
    private final BehaviorBaselineService baselineService;

    @Operation(summary = "行为基线分页查询")
    @PreAuthorize("hasAnyRole('ADMIN','SEC_ADMIN','AUDITOR','AUDIT_ADMIN')")
    @GetMapping("/baselines")
    public Result<PageResult<BehaviorBaseline>> baselines(@RequestParam(defaultValue = "1") long page,
                                                          @RequestParam(defaultValue = "20") long size,
                                                          @RequestParam(required = false) String subjectType,
                                                          @RequestParam(required = false) String dimension,
                                                          @RequestParam(required = false) String keyword) {
        long safePage = Math.max(1, page);
        long safeSize = Math.max(1, Math.min(size, MAX_PAGE_SIZE));
        if (subjectType != null && !subjectType.isBlank()) {
            if (!SUBJECT_TYPES.contains(subjectType)) return Result.fail(400, "subjectType 仅支持 USER/ASSET");
        } else {
            subjectType = null;
        }
        if (dimension != null && !dimension.isBlank()) {
            if (!DIMENSIONS.contains(dimension)) {
                return Result.fail(400, "dimension 仅支持 " + DIMENSION_HINT);
            }
        } else {
            dimension = null;
        }
        String kw = trimKeyword(keyword);
        long offset = (safePage - 1) * safeSize;
        List<BehaviorBaseline> records = baselineMapper.selectPageBaselines(
                subjectType, dimension, kw, offset, safeSize);
        // 列表页不回传基线大 JSON
        records.forEach(b -> b.setBaselineJson(null));
        long total = baselineMapper.countBaselines(subjectType, dimension, kw);
        return Result.ok(PageResult.of(records, total, safePage, safeSize));
    }

    @Operation(summary = "基线明细（直方图/分布 JSON）")
    @PreAuthorize("hasAnyRole('ADMIN','SEC_ADMIN','AUDITOR','AUDIT_ADMIN')")
    @GetMapping("/baselines/{id}")
    public Result<BehaviorBaseline> baselineDetail(@PathVariable Long id) {
        BehaviorBaseline b = baselineMapper.selectById(id);
        if (b == null) return Result.fail(404, "基线不存在");
        return Result.ok(b);
    }

    @Operation(summary = "异常行为事件分页查询")
    @PreAuthorize("hasAnyRole('ADMIN','SEC_ADMIN','AUDITOR','AUDIT_ADMIN')")
    @GetMapping("/anomalies")
    public Result<PageResult<BehaviorAnomaly>> anomalies(@RequestParam(defaultValue = "1") long page,
                                                         @RequestParam(defaultValue = "20") long size,
                                                         @RequestParam(required = false) Integer status,
                                                         @RequestParam(required = false) String dimension,
                                                         @RequestParam(required = false) String keyword) {
        long safePage = Math.max(1, page);
        long safeSize = Math.max(1, Math.min(size, MAX_PAGE_SIZE));
        Integer safeStatus = (status != null && status >= 0 && status <= 2) ? status : null;
        if (dimension != null && !dimension.isBlank()) {
            if (!DIMENSIONS.contains(dimension)) {
                return Result.fail(400, "dimension 仅支持 " + DIMENSION_HINT);
            }
        } else {
            dimension = null;
        }
        String kw = trimKeyword(keyword);
        long offset = (safePage - 1) * safeSize;
        List<BehaviorAnomaly> records = anomalyMapper.selectPageAnomalies(
                safeStatus, dimension, kw, offset, safeSize);
        long total = anomalyMapper.countAnomalies(safeStatus, dimension, kw);
        return Result.ok(PageResult.of(records, total, safePage, safeSize));
    }

    @Operation(summary = "异常行为处置")
    @PreAuthorize("hasRole('ADMIN')")
    @PutMapping("/anomalies/handle/{id}")
    public Result<Void> handle(@PathVariable Long id, @RequestParam Integer status,
                               @RequestParam(required = false) String remark) {
        if (status == null || status < 1 || status > 2) {
            return Result.fail(400, "status 仅允许 1(已确认) 或 2(误报忽略)");
        }
        if (anomalyMapper.selectById(id) == null) return Result.fail(404, "异常事件不存在");
        BehaviorAnomaly a = new BehaviorAnomaly();
        a.setId(id);
        a.setStatus(status);
        anomalyMapper.updateById(a);
        return Result.ok();
    }

    @Operation(summary = "手动触发基线训练")
    @PreAuthorize("hasAnyRole('ADMIN','SEC_ADMIN')")
    @PostMapping("/train")
    public Result<Integer> train() {
        return Result.ok(baselineService.trainAll());
    }

    @Operation(summary = "异常行为识别总览")
    @PreAuthorize("hasAnyRole('ADMIN','SEC_ADMIN','AUDITOR','AUDIT_ADMIN')")
    @GetMapping("/summary")
    public Result<Map<String, Object>> summary() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("baselineCount", baselineMapper.countAll());
        m.put("userBaselines", baselineMapper.countBySubjectType("USER"));
        m.put("assetBaselines", baselineMapper.countBySubjectType("ASSET"));
        m.put("anomalyTotal", anomalyMapper.countAll());
        m.put("anomalyOpen", anomalyMapper.countByStatus(0));
        m.put("anomalyHigh", anomalyMapper.countByMinScore(80));
        BehaviorBaseline latest = baselineMapper.selectLatestTrained();
        m.put("lastTrainTime", latest == null || latest.getLastTrainTime() == null
                ? null : latest.getLastTrainTime().toString());
        m.put("now", LocalDateTime.now().withNano(0).toString());
        return Result.ok(m);
    }

    /** 关键词裁剪：去空白、限长 64 */
    private static String trimKeyword(String keyword) {
        if (keyword == null || keyword.isBlank()) return null;
        String kw = keyword.trim();
        return kw.isEmpty() ? null : (kw.length() > 64 ? kw.substring(0, 64) : kw);
    }
}
