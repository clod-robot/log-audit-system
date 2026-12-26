package com.audit.collector.core;

import com.audit.collector.mapper.CollectDatasourceMapper;
import com.audit.concurrent.MetricsCollector;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.LocalDateTime;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.LongAdder;

/**
 * 采集统计：内存累加 + 定时批量回写，避免每条日志都 UPDATE 数据库。
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class CollectStatsService {

    private final CollectDatasourceMapper datasourceMapper;
    private final MetricsCollector metrics;

    private final Map<Long, LongAdder> counts = new ConcurrentHashMap<>();
    private final Map<Long, LongAdder> errors = new ConcurrentHashMap<>();
    private final Map<Long, LocalDateTime> lastArrival = new ConcurrentHashMap<>();
    /** 回写失败日志限频：避免 DB 持续不可用时每 30 秒刷屏 */
    private final AtomicLong lastFailureLogAt = new AtomicLong();

    public void markReceived(Long datasourceId) {
        if (datasourceId == null) {
            return;
        }
        counts.computeIfAbsent(datasourceId, k -> new LongAdder()).increment();
        lastArrival.put(datasourceId, LocalDateTime.now());
    }

    public void markError(Long datasourceId, String error) {
        if (datasourceId == null) {
            return;
        }
        errors.computeIfAbsent(datasourceId, k -> new LongAdder()).increment();
        try {
            datasourceMapper.markError(datasourceId, truncate(error, 480));
        } catch (Exception e) {
            log.debug("采集错误状态回写失败: {}", e.getMessage());
        }
    }

    /**
     * 每 30 秒把内存计数刷到数据库（单次只在有增量时执行）。
     *
     * <p>BUG-09：先读 sum()，DB 回写成功后再扣减 delta；回写失败不扣减，计数留在内存等下次重试，
     * 期间新到达的计数也不会被覆盖。失败计入指标并限频告警，避免刷屏。</p>
     */
    @Scheduled(fixedDelay = 30_000L)
    public synchronized void flush() {
        // FUN-03 角色矩阵：both（采集计数为进程内累加器，谁收日志谁负责刷库）
        for (Map.Entry<Long, LongAdder> e : counts.entrySet()) {
            LongAdder adder = e.getValue();
            long delta = adder.sum();
            if (delta <= 0) {
                continue;
            }
            Long id = e.getKey();
            try {
                datasourceMapper.accumulateCollected(id,
                        lastArrival.getOrDefault(id, LocalDateTime.now()), delta);
                // 只扣减本次成功写回的增量；DB 调用期间新增的计数保留
                adder.add(-delta);
            } catch (Exception ex) {
                metrics.increment("collect.stats.flush_failed");
                long now = System.currentTimeMillis();
                long last = lastFailureLogAt.get();
                if (now - last >= 60_000L && lastFailureLogAt.compareAndSet(last, now)) {
                    log.warn("采集计数回写失败，计数保留待重试 id={}, pending={}: {}", id, adder.sum(), ex.getMessage());
                } else {
                    log.debug("采集计数回写失败 id={}: {}", id, ex.getMessage());
                }
            }
        }
    }

    public long pendingOf(Long datasourceId) {
        LongAdder a = counts.get(datasourceId);
        return a == null ? 0 : a.sum();
    }

    public long errorCountOf(Long datasourceId) {
        LongAdder a = errors.get(datasourceId);
        return a == null ? 0 : a.sum();
    }

    private static String truncate(String s, int max) {
        if (s == null) {
            return null;
        }
        return s.length() > max ? s.substring(0, max) : s;
    }
}
