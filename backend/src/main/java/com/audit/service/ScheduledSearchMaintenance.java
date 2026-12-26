package com.audit.service;

import com.audit.entity.ScheduledSearch;
import com.audit.mapper.ScheduledSearchMapper;
import com.audit.mapper.ScheduledSearchRunMapper;
import com.audit.search.SearchProperties;
import com.audit.utils.RoleGuard;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.LocalDateTime;
import java.util.List;
import java.util.stream.Collectors;

/**
 * REL-06：定时检索生命周期维护。
 *
 * <ul>
 *   <li>按保留期分批清理 scheduled_search_run 执行留痕，防止表无限增长；</li>
 *   <li>巡检孤儿定时任务（saved_search 已删除/不存在），告警并禁用，避免每次触发都失败留痕。</li>
 * </ul>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class ScheduledSearchMaintenance {

    private final SearchProperties props;
    private final ScheduledSearchRunMapper runMapper;
    private final ScheduledSearchMapper taskMapper;

    @Scheduled(fixedDelayString = "${audit.search.schedule.cleanup-ms:3600000}", initialDelay = 120_000L)
    public void cleanup() {
        if (!RoleGuard.isWeb()) return;
        try {
            int days = props.getScheduleRunRetentionDays();
            if (days > 0) {
                LocalDateTime cutoff = LocalDateTime.now().minusDays(days);
                int total = 0;
                for (int i = 0; i < 200; i++) {
                    int n = runMapper.deleteOlderThan(cutoff, 1000);
                    total += n;
                    if (n < 1000) break;
                }
                if (total > 0) {
                    log.info("[定时检索] 清理过期执行留痕 {} 条（保留 {} 天）", total, days);
                }
            }
        } catch (Exception e) {
            log.warn("[定时检索] 清理执行留痕失败: {}", e.getMessage());
        }
        try {
            List<ScheduledSearch> orphans = taskMapper.selectOrphans(200);
            if (orphans != null && !orphans.isEmpty()) {
                List<Long> ids = orphans.stream().map(ScheduledSearch::getId).collect(Collectors.toList());
                log.warn("[定时检索] 发现 {} 个孤儿任务（保存检索已删除）: {}", ids.size(), ids);
                for (ScheduledSearch orphan : orphans) {
                    if (orphan.getEnabled() != null && orphan.getEnabled() == 1) {
                        ScheduledSearch patch = new ScheduledSearch();
                        patch.setId(orphan.getId());
                        patch.setEnabled(0);
                        patch.setUpdateTime(LocalDateTime.now());
                        taskMapper.updateById(patch);
                    }
                }
            }
        } catch (Exception e) {
            log.warn("[定时检索] 孤儿任务巡检失败: {}", e.getMessage());
        }
    }
}
