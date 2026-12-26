package com.audit.service;

import com.audit.entity.AlertEvent;
import com.audit.entity.SavedSearch;
import com.audit.entity.ScheduledSearch;
import com.audit.entity.ScheduledSearchRun;
import com.audit.entity.SysUser;
import com.audit.mapper.ScheduledSearchMapper;
import com.audit.mapper.ScheduledSearchRunMapper;
import com.audit.mapper.SysUserMapper;
import com.audit.mybatis.IdGen;
import com.audit.search.SearchProperties;
import com.audit.search.pipe.PipeEngine;
import com.audit.search.pipe.PipeModel;
import com.audit.security.DataScopeContext;
import com.audit.security.DataScopeResolver;
import com.audit.utils.RoleGuard;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * R5 定时检索执行器：仅 web 进程轮询到点任务；条件更新抢占（租约 + 抢占令牌）保证多实例只跑一次；
 * 后台执行时重新解析创建者当前状态与 DataScope，scope 缺失 fail-closed；
 * 每次执行写 scheduled_search_run；命中可按配置生成告警并用唯一键做同日原子去重。
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class ScheduledSearchRunner {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final int BATCH = 20;
    /** 单次抢占租约时长（秒）：执行中实例崩溃后到期可被其他实例重新抢占 */
    private static final long LEASE_SECONDS = 300L;

    private final SearchProperties props;
    private final ScheduledSearchMapper mapper;
    private final ScheduledSearchRunMapper runMapper;
    private final SavedSearchService savedSearchService;
    private final PipeEngine pipeEngine;
    private final AlertService alertService;
    private final SysUserMapper userMapper;
    private final DataScopeResolver dataScopeResolver;

    @Scheduled(fixedDelayString = "${audit.search.schedule.poll-ms:30000}")
    public void run() {
        if (!RoleGuard.isWeb()) return;
        if (!props.isScheduleEnabled()) return;
        LocalDateTime now = LocalDateTime.now();
        List<ScheduledSearch> due;
        try {
            due = mapper.selectDue(now, BATCH);
        } catch (Exception e) {
            log.error("[定时检索] 扫描待执行任务失败: {}", e.getMessage(), e);
            return;
        }
        if (due == null) return;
        for (ScheduledSearch task : due) {
            String claimToken = UUID.randomUUID().toString().replace("-", "");
            LocalDateTime leaseUntil = now.plusSeconds(LEASE_SECONDS);
            int claimed;
            try {
                claimed = mapper.claim(task.getId(), now, leaseUntil, claimToken);
            } catch (Exception e) {
                log.error("[定时检索] 抢占失败 id={}: {}", task.getId(), e.getMessage());
                continue;
            }
            if (claimed != 1) continue;
            executeOne(task, now, claimToken);
        }
    }

    private void executeOne(ScheduledSearch task, LocalDateTime now, String claimToken) {
        ScheduledSearchRun trace = new ScheduledSearchRun();
        trace.setId(IdGen.nextId());
        trace.setScheduledId(task.getId());
        trace.setSavedId(task.getSavedId());
        trace.setStartedAt(now);
        trace.setStatus("SUCCESS");

        boolean alertCandidate = false;
        boolean disableTask = false;
        String savedName = null;
        String savedPipe = null;
        int hits = 0;

        DataScopeContext.Info previous = DataScopeContext.get();
        try {
            // SEC-04：后台执行重新加载创建者当前状态与范围，scope 缺失 fail-closed
            SysUser creator = task.getOwner() == null ? null : userMapper.selectByUsername(task.getOwner());
            if (creator == null || (creator.getStatus() != null && creator.getStatus() == 0)) {
                disableTask = true;
                throw new IllegalStateException("创建者不存在或已停用，任务拒绝执行");
            }
            String creatorRole = creator.getRole() == null || creator.getRole().isBlank()
                    ? "VIEWER" : creator.getRole();
            String scope = dataScopeResolver.resolve(creator);
            if (scope == null || scope.isBlank()) {
                disableTask = true;
                throw new IllegalStateException("创建者数据范围为空，任务拒绝执行（fail-closed）");
            }
            DataScopeContext.set(new DataScopeContext.Info(
                    creator.getUsername(), creatorRole, scope, creator.getNodeCode()));

            SavedSearch saved = savedSearchService.loadRaw(task.getSavedId());
            // 创建者当前为 SELF 范围时，只能执行其本人创建的保存检索
            if ("SELF".equals(scope) && !creator.getUsername().equals(saved.getCreatedBy())) {
                disableTask = true;
                throw new IllegalStateException("保存的检索不属于任务创建者，任务拒绝执行");
            }
            savedName = saved.getName();
            savedPipe = saved.getPipeQuery();
            Map<String, Object> query;
            try {
                Map<String, Object> parsed = JSON.readValue(saved.getQueryJson(),
                        new TypeReference<Map<String, Object>>() {
                        });
                query = parsed == null ? Map.of() : parsed;
            } catch (Exception e) {
                query = Map.of();
            }
            PipeModel.Result result = pipeEngine.execute(savedPipe, query);
            hits = result.rows().size();
            trace.setHitCount(hits);
            alertCandidate = "ALERT".equalsIgnoreCase(task.getNotifyMode()) && hits > 0;
        } catch (Exception e) {
            trace.setStatus("FAILED");
            trace.setErrorMsg(String.valueOf(e.getMessage()).length() > 1000
                    ? String.valueOf(e.getMessage()).substring(0, 1000) : String.valueOf(e.getMessage()));
            log.error("[定时检索] 执行失败 id={} name={}: {}", task.getId(), task.getName(), e.getMessage(), e);
        } finally {
            if (previous != null) {
                DataScopeContext.set(previous);
            } else {
                DataScopeContext.clear();
            }
            trace.setFinishedAt(LocalDateTime.now());
            boolean claimedAlert = insertTraceWithAlertClaim(trace, alertCandidate);
            if (claimedAlert) {
                try {
                    Long alertId = createAlert(task, savedName, savedPipe, hits);
                    trace.setAlertId(alertId);
                    runMapper.updateById(trace);
                } catch (Exception e) {
                    // 告警创建失败：释放当日占位，允许后续运行重试
                    trace.setAlertDate(null);
                    try { runMapper.updateById(trace); } catch (Exception ignored) { }
                    log.error("[定时检索] 告警创建失败 id={}: {}", task.getId(), e.getMessage(), e);
                }
            }
            try {
                if (disableTask) {
                    // 创建者失效/范围为空/越权：按令牌禁用任务并释放租约（fail-closed，不再重复失败）
                    mapper.disableByClaim(task.getId(), claimToken, LocalDateTime.now());
                } else {
                    LocalDateTime next = ScheduledSearchService.nextRun(task.getCron(), LocalDateTime.now());
                    int updated = mapper.finish(task.getId(), claimToken, next, LocalDateTime.now());
                    if (updated != 1) {
                        log.warn("[定时检索] finish 未匹配抢占令牌（租约可能已被接管）id={}", task.getId());
                    }
                }
            } catch (Exception e) {
                // 下次运行时间计算失败：按令牌禁用任务并释放租约，避免忙循环
                log.error("[定时检索] 计算下次执行时间失败，禁用任务 id={}: {}", task.getId(), e.getMessage(), e);
                try { mapper.disableByClaim(task.getId(), claimToken, LocalDateTime.now()); }
                catch (Exception ignored) { }
            }
        }
    }

    /**
     * 写入执行留痕；告警候选行带 alert_date，由唯一键 (scheduled_id, alert_date) 原子抢占当日告警资格。
     *
     * @return true 表示本次成功抢占到当日告警资格
     */
    private boolean insertTraceWithAlertClaim(ScheduledSearchRun trace, boolean alertCandidate) {
        if (alertCandidate) {
            trace.setAlertDate(LocalDate.now());
            try {
                runMapper.insert(trace);
                return true;
            } catch (DuplicateKeyException dup) {
                // 同日告警已被其他执行抢占：改为无告警日期的普通留痕
                trace.setAlertDate(null);
            } catch (Exception e) {
                trace.setAlertDate(null);
                log.error("[定时检索] 留痕写入失败 id={}: {}", trace.getScheduledId(), e.getMessage(), e);
                return false;
            }
        }
        try {
            runMapper.insert(trace);
        } catch (Exception e) {
            log.error("[定时检索] 留痕写入失败 id={}: {}", trace.getScheduledId(), e.getMessage(), e);
        }
        return false;
    }

    private Long createAlert(ScheduledSearch task, String savedName, String savedPipe, int hits) {
        AlertEvent alert = new AlertEvent();
        alert.setEventId(UUID.randomUUID().toString().replace("-", ""));
        alert.setAlertTitle("定时检索命中：「" + task.getName() + "」");
        alert.setAlertType("定时检索");
        alert.setThreatLevel(3);
        alert.setRuleName(savedName);
        alert.setRawMessage("管道: " + savedPipe + "；命中 " + hits + " 条");
        alert.setRiskScore(50);
        alert.setEventTime(LocalDateTime.now());
        alert.setStatus(0);
        alertService.createAlert(alert);
        return alert.getId();
    }
}
