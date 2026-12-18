package com.audit.collector.core;

import com.audit.collector.mapper.CollectDatasourceMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.LocalDateTime;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.LongAdder;

/**
 * 采集统计：内存累加 + 定时批量回写，避免每条日志都 UPDATE 数据库。
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class CollectStatsService {

    private final CollectDatasourceMapper datasourceMapper;

    private final Map<Long, LongAdder> counts = new ConcurrentHashMap<>();
    private final Map<Long, LongAdder> errors = new ConcurrentHashMap<>();
    private final Map<Long, LocalDateTime> lastArrival = new ConcurrentHashMap<>();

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

    /** 每 30 秒把内存计数刷到数据库（单次只在有增量时执行） */
    @Scheduled(fixedDelay = 30_000L)
    public void flush() {
        for (Map.Entry<Long, LongAdder> e : counts.entrySet()) {
            long delta = e.getValue().sumThenReset();
            if (delta <= 0) {
                continue;
            }
            Long id = e.getKey();
            try {
                datasourceMapper.accumulateCollected(id,
                        lastArrival.getOrDefault(id, LocalDateTime.now()), delta);
            } catch (Exception ex) {
                log.debug("采集计数回写失败 id={}: {}", id, ex.getMessage());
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
