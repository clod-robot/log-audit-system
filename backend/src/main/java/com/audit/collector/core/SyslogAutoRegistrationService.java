package com.audit.collector.core;

import com.audit.collector.entity.CollectDatasource;
import com.audit.collector.mapper.CollectDatasourceMapper;
import com.audit.collector.model.CollectProtocol;
import com.audit.concurrent.ThreadPoolManager;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.Map;
import java.util.Queue;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Syslog 首次上报自动登记数据源。
 *
 * <p>被动接收的 Syslog（UDP/TCP/TLS）服务启动即全局监听，无需手动建数据源即可收日志。
 * 本服务在收到日志时按「协议 + 来源 IP」自动登记一条数据源，用于资产归属、采集量统计与健康度展示。
 *
 * <p>性能设计：
 * <ul>
 *   <li>内存缓存 {@code key=协议:IP -> datasourceId}，命中即返回，不查库；</li>
 *   <li>{@code computeIfAbsent} 保证同一来源并发首包只建一条；</li>
 *   <li>启动时预加载已有 Syslog 数据源，避免重启后重复建；</li>
 *   <li>采集计数在内存中累加，定时批量刷库，绝不逐条写 DB 阻塞收包线程。</li>
 * </ul>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class SyslogAutoRegistrationService {

    private final CollectDatasourceMapper datasourceMapper;
    private final ThreadPoolManager poolManager;

    /**
     * 自动登记总量上限（默认 5000）。UDP 源 IP 可伪造，若不设上限，攻击者用随机源 IP
     * 发包即可无限新建数据源（表洪泛 + 内存增长），因此超过上限后只对已登记来源计数。
     */
    @Value("${audit.collector.auto-register.max-entries:5000}")
    private int maxEntries;

    /** 每分钟新增登记配额（默认 60），限制伪造源 IP 的建源速率 */
    @Value("${audit.collector.auto-register.max-per-minute:60}")
    private int maxPerMinute;

    /** key = "PROTOCOL:IP"，value = 数据源 ID（ Long 非 null 即视为已登记） */
    private final ConcurrentHashMap<String, Long> registered = new ConcurrentHashMap<>();
    /** 待刷库的采集计数增量：datasourceId -> 累加条数 */
    private final ConcurrentHashMap<Long, AtomicLong> pendingCounts = new ConcurrentHashMap<>();
    /** 建源任务在途的 key：避免首包突发时为同一来源重复投递任务 */
    private final Set<String> inFlight = ConcurrentHashMap.newKeySet();
    /** 分钟窗口起点与新增计数（CAS 复位，无锁限流） */
    private final AtomicLong windowStart = new AtomicLong(System.currentTimeMillis());
    private final AtomicInteger windowCount = new AtomicInteger();
    /** 补登记队列：配额用尽的新来源留到下个窗口补建，队列有界防内存膨胀 */
    private final Queue<Pending> pending = new ConcurrentLinkedQueue<>();
    private final AtomicInteger pendingCount = new AtomicInteger();
    private static final int MAX_PENDING = 1_000;

    @EventListener(ApplicationReadyEvent.class)
    public void warmUp() {
        log.info("Syslog 自动登记服务就绪（按来源 IP 懒加载，首次上报自动建源）");
    }

    /**
     * 登记一条来源：缓存命中仅内存计数（O(1)），未命中时把建源动作投递到写线程池，
     * 绝不阻塞 Netty I/O 线程。
     *
     * @param clientIp  报文发送方 IP
     * @param transport UDP / TCP / TCP/TLS
     */
    public void register(String clientIp, String transport) {
        if (clientIp == null || clientIp.isBlank()) return;
        String protocol = protocolOf(transport);
        if (protocol == null) return;
        String key = protocol + ":" + clientIp;

        Long dsId = registered.get(key);
        if (dsId != null) {
            pendingCounts.computeIfAbsent(dsId, x -> new AtomicLong()).incrementAndGet();
            return;
        }
        // 容量上限：已登记来源仍计数，但不再新建（防伪造源 IP 表洪泛）
        if (registered.size() >= maxEntries) {
            return;
        }
        // 同一来源已在建源中：不重复消费配额，避免单来源首包突发挤占其他来源的配额
        if (inFlight.contains(key)) {
            return;
        }
        if (!tryAcquireQuota()) {
            // 配额用尽不等于丢弃：放入有界补登记队列，下个窗口由定时任务补建
            enqueuePending(protocol, clientIp, key);
            return;
        }
        submitRegistration(protocol, clientIp, key);
    }

    /** 异步建源；同一来源已有任务在途时直接忽略，避免首包突发把线程池队列打满 */
    private void submitRegistration(String protocol, String clientIp, String key) {
        if (!inFlight.add(key)) {
            return;
        }
        try {
            poolManager.getWritePool().submit(() -> {
                try {
                    Long id = registered.computeIfAbsent(key, k -> ensureDatasource(protocol, clientIp, k));
                    if (id != null) {
                        pendingCounts.computeIfAbsent(id, x -> new AtomicLong()).incrementAndGet();
                    }
                } finally {
                    inFlight.remove(key);
                }
            });
        } catch (RuntimeException e) {
            inFlight.remove(key);
            log.debug("自动登记任务提交失败: {}", e.getMessage());
        }
    }

    /** 有界补登记队列：队列满时新来源直接忽略（保护内存），不抛异常、不影响日志入湖 */
    private void enqueuePending(String protocol, String clientIp, String key) {
        if (pendingCount.incrementAndGet() > MAX_PENDING) {
            pendingCount.decrementAndGet();
            return;
        }
        pending.offer(new Pending(protocol, clientIp, key));
    }

    /** 用新窗口配额补登记排队中的来源，由 {@link #flushCounts()} 每 60 秒触发一次 */
    private void drainPending() {
        while (true) {
            Pending p = pending.poll();
            if (p == null) {
                return;
            }
            pendingCount.decrementAndGet();
            // 已被其他路径登记成功，或容量已满：跳过
            if (registered.containsKey(p.key()) || registered.size() >= maxEntries) {
                continue;
            }
            if (!tryAcquireQuota()) {
                // 本窗口配额仍用尽：放回队列，等下个窗口（不丢弃）
                if (pendingCount.incrementAndGet() <= MAX_PENDING) {
                    pending.offer(p);
                } else {
                    pendingCount.decrementAndGet();
                }
                return;
            }
            submitRegistration(p.protocol(), p.clientIp(), p.key());
        }
    }

    /**
     * 分钟级新增配额（简化令牌桶，CAS 复位窗口）。
     * 只限制“新建数据源”，已登记来源的计数不受影响，日志入湖也不受任何影响。
     */
    private boolean tryAcquireQuota() {
        long now = System.currentTimeMillis();
        long start = windowStart.get();
        if (now - start >= 60_000L && windowStart.compareAndSet(start, now)) {
            windowCount.set(0);
        }
        int count = windowCount.incrementAndGet();
        if (count > maxPerMinute) {
            if (count == maxPerMinute + 1) {
                log.warn("Syslog 自动登记达到分钟配额({}/min)，本分钟剩余新来源不再建源（防伪造源 IP 洪泛）",
                        maxPerMinute);
            }
            return false;
        }
        return true;
    }

    /** 建源（或查回已有），computeIfAbsent 的映射函数保证单 key 只执行一次 */
    private Long ensureDatasource(String protocol, String clientIp, String key) {
        try {
            CollectDatasource existing = datasourceMapper.selectByProtocolAndHost(protocol, clientIp);
            if (existing != null) {
                return existing.getId();
            }
            CollectDatasource ds = new CollectDatasource();
            ds.setSourceName(clientIp + " (" + protocol + " 自动登记)");
            ds.setProtocol(protocol);
            ds.setHost(clientIp);
            ds.setAssetCategory("网络设备");
            ds.setEnabled(1);
            ds.setHealthStatus(1);
            ds.setCollectedCount(0L);
            ds.setErrorCount(0L);
            ds.setRemark("Syslog 首次上报自动登记于 " + LocalDateTime.now());
            datasourceMapper.insert(ds);
            log.info("Syslog 自动登记数据源: {} -> {} (id={})", key, ds.getSourceName(), ds.getId());
            return ds.getId();
        } catch (Exception e) {
            log.warn("Syslog 自动登记失败（不影响日志入湖）: {} - {}", key, e.getMessage());
            return null; // 允许后续日志重试
        }
    }

    /** 定时批量刷采集计数（60 秒），避免逐条写库；同时清理被删数据源的陈旧缓存、补登记排队来源 */
    @Scheduled(fixedDelay = 60_000L, initialDelay = 60_000L)
    public void flushCounts() {
        // FUN-03 角色矩阵：both（Syslog 监听在 web/collector 均可能开启，计数与登记跟随监听进程）
        // 先补登记上个窗口因配额用尽而排队的来源（不丢弃、只延后）
        try {
            drainPending();
        } catch (Exception ex) {
            log.warn("补登记队列处理失败: {}", ex.getMessage());
        }
        LocalDateTime now = LocalDateTime.now();
        for (Map.Entry<Long, AtomicLong> e : pendingCounts.entrySet()) {
            long delta = e.getValue().getAndSet(0);
            if (delta <= 0) continue;
            try {
                int updated = datasourceMapper.accumulateCollected(e.getKey(), now, delta);
                if (updated == 0) {
                    // 数据源已被删除：清除其缓存映射，让后续日志重新自动登记
                    evictById(e.getKey());
                    pendingCounts.remove(e.getKey());
                }
            } catch (Exception ex) {
                log.warn("采集计数刷库失败 id={}: {}", e.getKey(), ex.getMessage());
                e.getValue().addAndGet(delta); // 回滚，下轮重试
            }
        }
    }

    private void evictById(Long dsId) {
        registered.entrySet().removeIf(e -> e.getValue() != null && e.getValue().equals(dsId));
    }

    /** 数据源被删除时清理缓存（由外部删除流程调用，非必须） */
    public void evict(String protocol, String clientIp) {
        if (protocol != null && clientIp != null) registered.remove(protocol + ":" + clientIp);
    }

    /** 传输层 -> 协议码 */
    private static String protocolOf(String transport) {
        if (transport == null) return CollectProtocol.SYSLOG_UDP.name();
        if (transport.startsWith("TLS") || "TCP/TLS".equals(transport)) return CollectProtocol.SYSLOG_TLS.name();
        if ("TCP".equalsIgnoreCase(transport)) return CollectProtocol.SYSLOG_TCP.name();
        if ("UDP".equalsIgnoreCase(transport)) return CollectProtocol.SYSLOG_UDP.name();
        return CollectProtocol.SYSLOG_UDP.name();
    }

    /** 待补登记来源（配额用尽时暂存，下个窗口重试） */
    private record Pending(String protocol, String clientIp, String key) {
    }
}
