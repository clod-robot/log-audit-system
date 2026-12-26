package com.audit.collector.core;

import com.audit.collector.mapper.CollectDatasourceMapper;
import com.audit.concurrent.MetricsCollector;
import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/** BUG-09：flush 失败不丢计数、失败指标与下次重试成功写回。 */
class CollectStatsServiceTest {

    @Test
    void failedFlushKeepsCountsAndRetriesNextTime() {
        CollectDatasourceMapper mapper = mock(CollectDatasourceMapper.class);
        MetricsCollector metrics = new MetricsCollector();
        CollectStatsService svc = new CollectStatsService(mapper, metrics);

        svc.markReceived(7L);
        svc.markReceived(7L);
        svc.markReceived(7L);
        assertEquals(3, svc.pendingOf(7L));

        when(mapper.accumulateCollected(eq(7L), any(LocalDateTime.class), anyLong()))
                .thenThrow(new RuntimeException("db down"));
        svc.flush();

        assertEquals(3, svc.pendingOf(7L), "DB 异常后计数必须保留在内存");
        assertEquals(1, metrics.get("collect.stats.flush_failed"));

        // 失败期间继续到达的日志与旧计数合并保留
        svc.markReceived(7L);
        assertEquals(4, svc.pendingOf(7L));

        reset(mapper);
        when(mapper.accumulateCollected(eq(7L), any(LocalDateTime.class), eq(4L))).thenReturn(1);
        svc.flush();

        verify(mapper).accumulateCollected(eq(7L), any(LocalDateTime.class), eq(4L));
        assertEquals(0, svc.pendingOf(7L), "成功写回后扣减已写回增量");
        assertEquals(1, metrics.get("collect.stats.flush_failed"), "成功不增加失败计数");

        svc.flush();
        verify(mapper, times(1)).accumulateCollected(anyLong(), any(LocalDateTime.class), anyLong());
    }
}
