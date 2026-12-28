package com.audit.analyze.behavior;

import com.audit.analyze.DetectionQueryCache;
import com.audit.concurrent.ThreadPoolManager;
import com.audit.entity.AuditLog;
import com.audit.mapper.AuditLogMapper;
import com.audit.mapper.BehaviorAnomalyMapper;
import com.audit.mapper.BehaviorBaselineMapper;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.core.RedisTemplate;

import java.time.LocalDateTime;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;

/** OPT-C4：行为基线实时检测查询缓存 + 同步检测入口 */
class BehaviorBaselineServiceCacheTest {

    @Test
    void detectNowQueriesBaselineOnceWithinTtl() {
        AuditLogMapper audit = mock(AuditLogMapper.class);
        BehaviorBaselineMapper baseline = mock(BehaviorBaselineMapper.class);
        BehaviorAnomalyMapper anomaly = mock(BehaviorAnomalyMapper.class);
        @SuppressWarnings("unchecked")
        RedisTemplate<String, Object> redis = mock(RedisTemplate.class);
        ThreadPoolManager pools = mock(ThreadPoolManager.class);
        DetectionQueryCache cache = new DetectionQueryCache();
        BehaviorBaselineService svc = new BehaviorBaselineService(audit, baseline, anomaly, redis, pools, cache);

        AuditLog l = new AuditLog();
        l.setUserName("u1");
        l.setHostName("h1");
        l.setSourceIp("10.0.0.1");
        l.setLogTime(LocalDateTime.now());

        svc.detectNow(l);
        svc.detectNow(l);
        svc.detectNow(l);

        // 4 个维度（LOGIN_HOUR / LOGIN_IP / OP_FREQ / TRAFFIC）各只回源一次
        verify(baseline, times(4)).selectBySubjectDimension(anyString(), anyString(), anyString());
        assertTrue(cache.hits() >= 8, "重复检测应命中缓存, hits=" + cache.hits());
        // 同步路径不再向 alertPool 提交
        verify(pools, never()).getAlertPool();
    }
}
