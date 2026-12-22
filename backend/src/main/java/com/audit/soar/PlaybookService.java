package com.audit.soar;

import com.audit.entity.*;
import com.audit.mapper.*;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.*;

/**
 * SOAR 剧本管理与运行编排（保存校验、手动运行、执行详情、统计）。
 * 执行引擎见 {@link PlaybookEngine}，审批见 {@link PlaybookEngine#decide}。
 */
@Service
@RequiredArgsConstructor
public class PlaybookService {

    private static final Set<String> RISK_LEVELS = Set.of("LOW", "MEDIUM", "HIGH");

    private final SoarPlaybookMapper playbookMapper;
    private final SoarExecutionMapper executionMapper;
    private final SoarNodeRunMapper nodeRunMapper;
    private final SoarApprovalMapper approvalMapper;
    private final ResponseActionMapper actionMapper;
    private final AlertEventMapper alertEventMapper;
    private final PlaybookEngine engine;

    // ==================== 剧本管理 ====================

    public SoarPlaybook save(SoarPlaybook in, String operator) {
        if (in == null) {
            throw new IllegalArgumentException("剧本内容不能为空");
        }
        String code = in.getPlaybookCode() == null ? "" : in.getPlaybookCode().trim();
        if (!code.matches("[A-Za-z][A-Za-z0-9_-]{1,63}")) {
            throw new IllegalArgumentException("剧本编码必须以字母开头，仅字母数字下划线中划线，长度 2-64");
        }
        String name = in.getName() == null ? "" : in.getName().trim();
        if (name.isEmpty() || name.length() > 128) {
            throw new IllegalArgumentException("剧本名称必填且不超过 128 字符");
        }
        if (in.getDescription() != null && in.getDescription().length() > 500) {
            throw new IllegalArgumentException("说明不超过 500 字符");
        }
        if (in.getTriggerMinLevel() != null && (in.getTriggerMinLevel() < 1 || in.getTriggerMinLevel() > 5)) {
            throw new IllegalArgumentException("自动触发最低等级必须为 1-5");
        }
        if (in.getTriggerAlertType() != null && in.getTriggerAlertType().length() > 200) {
            throw new IllegalArgumentException("触发事件类型不超过 200 字符");
        }
        int auto = in.getAutoExecute() == null ? 0 : in.getAutoExecute();
        int dry = in.getDryRun() == null ? 0 : in.getDryRun();
        int enabled = in.getEnabled() == null ? 1 : in.getEnabled();
        if ((auto != 0 && auto != 1) || (dry != 0 && dry != 1) || (enabled != 0 && enabled != 1)) {
            throw new IllegalArgumentException("autoExecute/dryRun/enabled 仅允许 0 或 1");
        }
        int timeout = in.getTimeoutSeconds() == null ? 3600 : in.getTimeoutSeconds();
        if (timeout < 0 || timeout > 86400) {
            throw new IllegalArgumentException("timeoutSeconds 必须在 0-86400 之间（0=不限）");
        }
        SoarPlaybook existing = in.getId() == null ? null : playbookMapper.selectById(in.getId());
        if (in.getId() != null && existing == null) {
            throw new IllegalArgumentException("剧本不存在");
        }
        SoarPlaybook dup = playbookMapper.selectByCode(code);
        if (dup != null && (existing == null || !dup.getId().equals(existing.getId()))) {
            throw new IllegalArgumentException("剧本编码已存在: " + code);
        }
        PlaybookGraph graph = PlaybookGraph.parse(in.getGraphJson());
        final SoarPlaybook self = existing;
        PlaybookValidator.validate(graph, existing == null ? null : existing.getId(),
                id -> actionMapper.selectById(id), c -> playbookMapper.selectByCode(c));

        if (existing == null) {
            in.setPlaybookCode(code);
            in.setName(name);
            in.setTriggerAlertType(emptyToNull(in.getTriggerAlertType()));
            in.setAutoExecute(auto);
            in.setDryRun(dry);
            in.setEnabled(enabled);
            in.setTimeoutSeconds(timeout);
            in.setVersion(1);
            in.setCreatedBy(operator);
            in.setDeleted(0L);
            playbookMapper.insert(in);
            return playbookMapper.selectById(in.getId());
        }
        SoarPlaybook patch = new SoarPlaybook();
        patch.setId(existing.getId());
        patch.setName(name);
        patch.setDescription(in.getDescription());
        patch.setGraphJson(in.getGraphJson());
        patch.setTriggerMinLevel(in.getTriggerMinLevel());
        patch.setTriggerAlertType(emptyToNull(in.getTriggerAlertType()));
        patch.setAutoExecute(auto);
        patch.setDryRun(dry);
        patch.setEnabled(enabled);
        patch.setTimeoutSeconds(timeout);
        patch.setVersion((existing.getVersion() == null ? 0 : existing.getVersion()) + 1);
        playbookMapper.updateById(patch);
        return playbookMapper.selectById(existing.getId());
    }

    public SoarPlaybook toggle(Long id, int enabled, String operator) {
        if (enabled != 0 && enabled != 1) {
            throw new IllegalArgumentException("enabled 仅允许 0 或 1");
        }
        SoarPlaybook pb = playbookMapper.selectById(id);
        if (pb == null) {
            throw new IllegalArgumentException("剧本不存在");
        }
        SoarPlaybook patch = new SoarPlaybook();
        patch.setId(id);
        patch.setEnabled(enabled);
        playbookMapper.updateById(patch);
        return playbookMapper.selectById(id);
    }

    public void delete(Long id) {
        SoarPlaybook pb = playbookMapper.selectById(id);
        if (pb == null) {
            throw new IllegalArgumentException("剧本不存在");
        }
        // B5：存在运行中/待审批/等待中的执行时禁止删除，避免审计链路与执行详情断裂
        if (executionMapper.countActiveByPlaybook(id) > 0) {
            throw new IllegalArgumentException("剧本存在运行中的执行，请先取消或等待执行结束");
        }
        playbookMapper.deleteById(id);
    }

    // ==================== 运行 ====================

    /** 手动运行剧本（异步执行，立即返回执行记录；dryRun 缺省取剧本配置） */
    public SoarExecution run(Long playbookId, Long alertId, Boolean dryRunOverride, String operator) {
        SoarPlaybook pb = playbookMapper.selectById(playbookId);
        if (pb == null) {
            throw new IllegalArgumentException("剧本不存在");
        }
        if (pb.getEnabled() != null && pb.getEnabled() != 1) {
            throw new IllegalArgumentException("剧本未启用，无法运行");
        }
        if (alertId == null) {
            throw new IllegalArgumentException("缺少触发告警 alertId");
        }
        AlertEvent alert = alertEventMapper.selectById(alertId);
        if (alert == null) {
            throw new IllegalArgumentException("告警不存在: " + alertId);
        }
        boolean dry = dryRunOverride != null ? dryRunOverride : (pb.getDryRun() != null && pb.getDryRun() == 1);
        return engine.submitStart(pb, alert, PlaybookEngine.TRIGGER_MANUAL, dry, operator);
    }

    // ==================== 查询与统计 ====================

    public Map<String, Object> executionDetail(Long executionId) {
        SoarExecution exec = executionMapper.selectById(executionId);
        if (exec == null) {
            return null;
        }
        List<SoarNodeRun> runs = nodeRunMapper.listByExecution(executionId, 500);
        List<SoarApproval> approvals = approvalMapper.page(null, executionId, 0, 200, null);
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("execution", exec);
        m.put("nodeRuns", runs == null ? List.of() : runs);
        m.put("approvals", approvals == null ? List.of() : approvals);
        return m;
    }

    public Map<String, Object> statistics(Integer days) {
        int d = days == null ? 30 : Math.max(1, Math.min(365, days));
        LocalDateTime from = LocalDateTime.now().minusDays(d);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("days", d);
        Map<String, Object> byStatus = new LinkedHashMap<>();
        for (String s : new String[]{SoarExecution.STATUS_RUNNING, SoarExecution.STATUS_WAITING,
                SoarExecution.STATUS_WAITING_APPROVAL, SoarExecution.STATUS_SUCCEEDED,
                SoarExecution.STATUS_FAILED, SoarExecution.STATUS_CANCELLED}) {
            byStatus.put(s, 0L);
        }
        long total = 0;
        List<Map<String, Object>> stats = executionMapper.statusStats(from);
        if (stats != null) {
            for (Map<String, Object> row : stats) {
                if (row == null || row.get("status") == null) {
                    continue;
                }
                long cnt = toLong(row.get("total"));
                byStatus.put(String.valueOf(row.get("status")), cnt);
                total += cnt;
            }
        }
        out.put("byStatus", byStatus);
        out.put("total", total);
        out.put("active", executionMapper.countActive());
        out.put("pendingApprovals", approvalMapper.countPending());
        out.put("playbooks", playbookMapper.countAll());
        out.put("enabledPlaybooks", playbookMapper.countEnabled());
        long succeeded = toLong(byStatus.get(SoarExecution.STATUS_SUCCEEDED));
        out.put("successRate", total == 0 ? 0.0 : Math.round(succeeded * 1000.0 / total) / 10.0);
        return out;
    }

    public static String normalizeRisk(String risk) {
        String r = risk == null || risk.isBlank() ? "LOW" : risk.trim().toUpperCase();
        if (!RISK_LEVELS.contains(r)) {
            throw new IllegalArgumentException("riskLevel 仅支持 LOW/MEDIUM/HIGH");
        }
        return r;
    }

    private static long toLong(Object v) {
        if (v instanceof Number n) {
            return n.longValue();
        }
        try {
            return v == null ? 0L : Long.parseLong(String.valueOf(v));
        } catch (Exception e) {
            return 0L;
        }
    }

    private static String emptyToNull(String s) {
        return s == null || s.isBlank() ? null : s.trim();
    }
}
