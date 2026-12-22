package com.audit.service;

import com.audit.entity.AlertEvent;
import com.audit.entity.SavedSearch;
import com.audit.entity.ScheduledSearch;
import com.audit.entity.ScheduledSearchRun;
import com.audit.mapper.ScheduledSearchMapper;
import com.audit.mapper.ScheduledSearchRunMapper;
import com.audit.mybatis.IdGen;
import com.audit.search.SearchProperties;
import com.audit.search.pipe.PipeEngine;
import com.audit.search.pipe.PipeModel;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * R5 定时检索执行器：web 进程轮询到点任务，条件更新抢占（多实例只跑一次），
 * 每次执行写 scheduled_search_run；命中可按配置生成告警并做同日去重。
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class ScheduledSearchRunner {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final int BATCH = 20;

    private final SearchProperties props;
    private final ScheduledSearchMapper mapper;
    private final ScheduledSearchRunMapper runMapper;
    private final SavedSearchService savedSearchService;
    private final PipeEngine pipeEngine;
    private final AlertService alertService;

    @Scheduled(fixedDelayString = "${audit.search.schedule.poll-ms:30000}")
    public void run() {
        if (!props.isScheduleEnabled()) return;
        LocalDateTime now = LocalDateTime.now();
        List<ScheduledSearch> due;
        try {
            due = mapper.selectDue(now, BATCH);
        } catch (Exception e) {
            log.error("[定时检索] 扫描待执行任务失败: {}", e.getMessage(), e);
            return;
        }
        for (ScheduledSearch task : due) {
            if (mapper.claim(task.getId(), now) != 1) continue;
            executeOne(task, now);
        }
    }

    private void executeOne(ScheduledSearch task, LocalDateTime now) {
        ScheduledSearchRun trace = new ScheduledSearchRun();
        trace.setId(IdGen.nextId());
        trace.setScheduledId(task.getId());
        trace.setSavedId(task.getSavedId());
        trace.setStartedAt(now);
        trace.setStatus("SUCCESS");
        try {
            SavedSearch saved = savedSearchService.require(task.getSavedId());
            Map<String, Object> query;
            try {
                Map<String, Object> parsed = JSON.readValue(saved.getQueryJson(),
                        new TypeReference<Map<String, Object>>() {
                        });
                query = parsed == null ? Map.of() : parsed;
            } catch (Exception e) {
                query = Map.of();
            }
            PipeModel.Result result = pipeEngine.execute(saved.getPipeQuery(), query);
            int hits = result.rows().size();
            trace.setHitCount(hits);
            if ("ALERT".equalsIgnoreCase(task.getNotifyMode()) && hits > 0) {
                long today = runMapper.countAlertSince(task.getId(), LocalDate.now().atStartOfDay());
                if (today == 0) {
                    trace.setAlertId(createAlert(task, saved, hits));
                }
            }
        } catch (Exception e) {
            trace.setStatus("FAILED");
            trace.setErrorMsg(String.valueOf(e.getMessage()).length() > 1000
                    ? String.valueOf(e.getMessage()).substring(0, 1000) : String.valueOf(e.getMessage()));
            log.error("[定时检索] 执行失败 id={} name={}: {}", task.getId(), task.getName(), e.getMessage(), e);
        } finally {
            trace.setFinishedAt(LocalDateTime.now());
            try {
                runMapper.insert(trace);
            } catch (Exception e) {
                log.error("[定时检索] 留痕写入失败 id={}: {}", task.getId(), e.getMessage(), e);
            }
            try {
                LocalDateTime next = ScheduledSearchService.nextRun(task.getCron(), LocalDateTime.now());
                mapper.finish(task.getId(), next, LocalDateTime.now());
            } catch (Exception e) {
                // 下次运行时间计算失败：禁用任务并记录，避免反复抢占造成忙循环
                log.error("[定时检索] 计算下次执行时间失败，禁用任务 id={}: {}", task.getId(), e.getMessage(), e);
                task.setEnabled(0);
                task.setUpdateTime(LocalDateTime.now());
                mapper.updateById(task);
            }
        }
    }

    private Long createAlert(ScheduledSearch task, SavedSearch saved, int hits) {
        AlertEvent alert = new AlertEvent();
        alert.setEventId(UUID.randomUUID().toString().replace("-", ""));
        alert.setAlertTitle("定时检索命中：「" + task.getName() + "」");
        alert.setAlertType("定时检索");
        alert.setThreatLevel(3);
        alert.setRuleName(saved.getName());
        alert.setRawMessage("管道: " + saved.getPipeQuery() + "；命中 " + hits + " 条");
        alert.setRiskScore(50);
        alert.setEventTime(LocalDateTime.now());
        alert.setStatus(0);
        alertService.createAlert(alert);
        return alert.getId();
    }
}
