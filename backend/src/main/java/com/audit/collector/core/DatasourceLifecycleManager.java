package com.audit.collector.core;

import com.audit.collector.entity.CollectDatasource;
import com.audit.collector.mapper.CollectDatasourceMapper;
import com.audit.collector.model.CollectProtocol;
import com.audit.collector.spi.AdapterRegistry;
import com.audit.collector.spi.LogSourceAdapter;
import jakarta.annotation.PreDestroy;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 采集数据源生命周期编排：
 * 启动时拉起全部启用数据源，运行期支持新增/停用即时生效，并定时自愈（通道掉了自动重建）。
 *
 * <p>热更新要点：</p>
 * <ul>
 *   <li>增量重载：只停用「已删除/已禁用」的数据源，只重启「新增或配置变化」的数据源，
 *       避免原实现「全停再全启」造成采集空窗；</li>
 *   <li>停止不依赖 DB 行：以启动时记录的协议为准，即使数据源行已被删除也能正确停掉适配器，
 *       修复原实现「先删行再 stop → 查不到行 → 适配器永不停止」的僵尸采集；</li>
 *   <li>失败退避：自愈失败按指数退避（15s→5min），避免对不可达目标每 60s 重试刷日志、耗连接。</li>
 * </ul>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class DatasourceLifecycleManager {

    private final CollectDatasourceMapper datasourceMapper;
    private final AdapterRegistry registry;

    /** 已启动的数据源（key=datasourceId） */
    private final Set<Long> started = ConcurrentHashMap.newKeySet();
    /** 已启动数据源使用的协议，停止时无需回查 DB（行被删除后仍能正确 stop） */
    private final Map<Long, CollectProtocol> startedProtocols = new ConcurrentHashMap<>();
    /** 已启动数据源的配置指纹：用于判断热重载时是否需要重启 */
    private final Map<Long, Integer> startedConfigHash = new ConcurrentHashMap<>();
    /** 启动失败退避：id -> [失败次数, 下次允许重试时间戳] */
    private final Map<Long, long[]> startBackoff = new ConcurrentHashMap<>();

    private static final long BACKOFF_BASE_MS = 15_000L;
    private static final long BACKOFF_MAX_MS = 300_000L;

    @EventListener(ApplicationReadyEvent.class)
    public void onReady() {
        reloadAll();
    }

    /**
     * 增量重载：与定时自愈共用同一把锁，避免并发启动/停止同一通道。
     *
     * @return 本次新启动（或重启）成功的数据源数量
     */
    public synchronized int reloadAll() {
        List<CollectDatasource> list = datasourceMapper.selectEnabled();
        Set<Long> desired = new HashSet<>();
        for (CollectDatasource ds : list) {
            if (ds != null && ds.getId() != null) {
                desired.add(ds.getId());
            }
        }
        // 1) 停用已删除 / 已禁用的数据源
        for (Long id : new ArrayList<>(started)) {
            if (!desired.contains(id)) {
                safeStop(id);
                started.remove(id);
            }
        }
        // 2) 仅启动新增或配置变化的数据源，未变化的保持运行，避免采集空窗
        int ok = 0;
        for (CollectDatasource ds : list) {
            if (ds == null || ds.getId() == null) {
                continue;
            }
            boolean unchanged = started.contains(ds.getId())
                    && Objects.equals(startedConfigHash.get(ds.getId()), ds.hashCode());
            if (unchanged) {
                continue;
            }
            if (startOne(ds, false)) {
                ok++;
            }
        }
        log.info("采集编排完成：启用数据源 {} 个，本次新增/重启成功 {} 个，在运行 {} 个",
                list.size(), ok, started.size());
        return ok;
    }

    /** 保存数据源后调用：强制重启（忽略退避），确保新配置立即生效 */
    public boolean startOne(CollectDatasource ds) {
        return startOne(ds, true);
    }

    private boolean startOne(CollectDatasource ds, boolean force) {
        if (ds == null || ds.getId() == null) {
            return false;
        }
        if (!force && inBackoff(ds.getId())) {
            return false;
        }
        CollectProtocol protocol = CollectProtocol.of(ds.getProtocol());
        LogSourceAdapter adapter = registry.get(protocol);
        if (adapter == null) {
            log.warn("数据源[{}]协议 {} 无可用适配器", ds.getSourceName(), ds.getProtocol());
            return false;
        }
        try {
            adapter.start(ds);
            started.add(ds.getId());
            startedProtocols.put(ds.getId(), protocol);
            startedConfigHash.put(ds.getId(), ds.hashCode());
            startBackoff.remove(ds.getId());
            return true;
        } catch (Exception e) {
            log.error("数据源[{}]启动失败: {}", ds.getSourceName(), e.getMessage());
            recordBackoff(ds.getId());
            return false;
        }
    }

    public void stopOne(Long datasourceId) {
        safeStop(datasourceId);
        started.remove(datasourceId);
    }

    private void safeStop(Long id) {
        CollectProtocol protocol = startedProtocols.remove(id);
        startedConfigHash.remove(id);
        startBackoff.remove(id);
        try {
            if (protocol != null) {
                LogSourceAdapter adapter = registry.get(protocol);
                if (adapter != null) {
                    adapter.stop(id);
                }
                return;
            }
            // 兜底：未记录协议（如启动前遗留）时才回查 DB
            CollectDatasource ds = datasourceMapper.selectById(id);
            if (ds == null) {
                return;
            }
            LogSourceAdapter adapter = registry.get(CollectProtocol.of(ds.getProtocol()));
            if (adapter != null) {
                adapter.stop(id);
            }
        } catch (Exception e) {
            log.debug("停止数据源 {} 失败: {}", id, e.getMessage());
        }
    }

    public boolean isStarted(Long id) {
        return started.contains(id);
    }

    /** 每 60 秒自愈：启用的数据源若通道缺失则重建（失败按指数退避，避免重试风暴） */
    @Scheduled(fixedDelay = 60_000L)
    public synchronized void heal() {
        // FUN-03 角色矩阵：both（数据源适配器由当前进程按需拉起，自愈必须跟随实际运行进程）
        List<CollectDatasource> list = datasourceMapper.selectEnabled();
        for (CollectDatasource ds : list) {
            if (ds == null || ds.getId() == null) {
                continue;
            }
            if (started.contains(ds.getId())) {
                LogSourceAdapter adapter = registry.get(CollectProtocol.of(ds.getProtocol()));
                if (adapter != null && !adapter.running(ds.getId()) && !inBackoff(ds.getId())) {
                    log.warn("数据源[{}]通道已中断，触发自愈重启", ds.getSourceName());
                    startOne(ds, false);
                }
            } else {
                startOne(ds, false);
            }
        }
    }

    private boolean inBackoff(Long id) {
        long[] state = startBackoff.get(id);
        return state != null && System.currentTimeMillis() < state[1];
    }

    /** 指数退避：15s, 30s, 60s, 120s, 240s, 之后固定 5 分钟 */
    private void recordBackoff(Long id) {
        long now = System.currentTimeMillis();
        startBackoff.compute(id, (k, state) -> {
            long failures = state == null ? 1 : state[0] + 1;
            int shift = (int) Math.min(5, failures - 1);
            long delay = Math.min(BACKOFF_MAX_MS, BACKOFF_BASE_MS << shift);
            return new long[]{failures, now + delay};
        });
    }

    @PreDestroy
    public void shutdown() {
        for (Long id : new ArrayList<>(started)) {
            safeStop(id);
        }
        started.clear();
    }
}
