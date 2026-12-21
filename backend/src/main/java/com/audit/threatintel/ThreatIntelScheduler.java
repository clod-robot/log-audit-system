package com.audit.threatintel;

import com.audit.config.ThreatIntelProperties;
import com.audit.mapper.IocHitMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.LocalDateTime;

/**
 * 威胁情报定时任务：刷新匹配缓存、拉取启用的情报源、清理过期命中记录。
 *
 * <p>仅 web 主进程执行（与其余定时任务一致），避免 collector 进程重复跑。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class ThreatIntelScheduler {

    private final ThreatIntelService service;
    private final ThreatIntelProperties props;
    private final IocHitMapper hitMapper;

    /** 定时刷新匹配缓存（把库里的 IOC 变更发布到内存快照） */
    @Scheduled(fixedDelayString = "#{${audit.threat-intel.cache-refresh-seconds:60} * 1000}",
            initialDelay = 30_000)
    public void refreshCache() {
        if (!com.audit.utils.RoleGuard.isWeb()) return;
        try {
            int n = service.refreshCache();
            log.debug("威胁情报缓存刷新: {} 条 IOC", n);
        } catch (Exception e) {
            log.warn("威胁情报缓存刷新异常: {}", e.getMessage());
        }
    }

    /** 定时拉取启用的情报源（默认关闭；须先放通出站白名单） */
    @Scheduled(fixedDelayString = "#{${audit.threat-intel.cache-refresh-seconds:60} * 1000}",
            initialDelay = 60_000)
    public void pullFeeds() {
        if (!com.audit.utils.RoleGuard.isWeb()) return;
        if (!props.isFeedPullEnabled()) return;
        try {
            service.pullAllEnabled();
        } catch (Exception e) {
            log.warn("情报源定时拉取异常: {}", e.getMessage());
        }
    }

    /** 每日清理过期命中记录（保留天数由配置决定，0 表示不清理） */
    @Scheduled(cron = "0 20 3 * * ?")
    public void purgeHits() {
        if (!com.audit.utils.RoleGuard.isWeb()) return;
        int days = props.getHitRetentionDays();
        if (days <= 0) return;
        try {
            int deleted = hitMapper.purgeBefore(LocalDateTime.now().minusDays(days));
            if (deleted > 0) log.info("清理过期 IOC 命中记录 {} 条", deleted);
        } catch (Exception e) {
            log.warn("清理 IOC 命中记录异常: {}", e.getMessage());
        }
    }
}
