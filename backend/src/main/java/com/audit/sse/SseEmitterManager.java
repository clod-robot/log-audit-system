package com.audit.sse;

import com.audit.concurrent.MetricsCollector;
import com.audit.concurrent.ThreadPoolManager;
import com.audit.pattern.observer.DashboardSubject;
import com.audit.pattern.observer.DashboardSubject.DashboardObserver;
import com.audit.security.DataScopeContext;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * 【观察者模式 + SSE】大屏推送管理器
 * <p>
 * 安全与并发修复：
 * <ul>
 *   <li>P0-4：每个连接保存建立时的数据范围快照，告警按范围裁剪，杜绝向 VIEWER 等广播全量告警；</li>
 *   <li>P1-9：每连接一个“邮箱 + 合并写线程”，同一连接的多次推送合并为顺序写入，
 *       不再为“每个事件 × 每个客户端”提交任务；线程池拒绝时只丢事件并计数，绝不误删健康连接。</li>
 * </ul>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class SseEmitterManager implements DashboardSubject {

    /** 每连接邮箱容量：仅保留最近事件，旧的大屏快照可被新快照覆盖 */
    private static final int MAILBOX_CAPACITY = 16;

    private final ThreadPoolManager poolManager;
    private final MetricsCollector metrics;

    /** 全局最大 SSE 连接数（防 DoS） */
    @Value("${audit.sse.max-clients:100}")
    private int maxClients;

    /** 单个连接超时时间（毫秒），默认 10 分钟 */
    @Value("${audit.sse.timeout-ms:600000}")
    private long timeoutMs;

    /** 未归属告警是否对 NODE 可见，与 DataScopeHelper 保持一致 */
    @Value("${audit.datascope.show-unassigned:false}")
    private boolean showUnassigned;

    private final Map<String, Client> clients = new ConcurrentHashMap<>();

    /** 待推送事件（事件名 + 数据） */
    private record SseEvent(String name, Map<String, Object> payload) {
    }

    /** 单连接状态：范围快照 + 有界邮箱 + 合并写标记 */
    private static final class Client {
        private final String id;
        private final SseEmitter emitter;
        private final DataScopeContext.Info scope;
        private final String scopeKey;
        private final BlockingQueue<SseEvent> mailbox = new ArrayBlockingQueue<>(MAILBOX_CAPACITY);
        private final AtomicBoolean flushing = new AtomicBoolean(false);

        private Client(String id, SseEmitter emitter, DataScopeContext.Info scope, String scopeKey) {
            this.id = id;
            this.emitter = emitter;
            this.scope = scope;
            this.scopeKey = scopeKey;
        }
    }

    /** 新建一个 SSE 连接（观察者注册）；达到上限返回 null */
    public synchronized SseEmitter createEmitter(DataScopeContext.Info scope) {
        if (clients.size() >= maxClients) {
            log.warn("SSE 连接数已达上限 {}，拒绝新连接", maxClients);
            return null;
        }
        String id = UUID.randomUUID().toString();
        SseEmitter emitter = new SseEmitter(timeoutMs);   // 安全修复：有界超时，不再永不过期
        Client client = new Client(id, emitter, scope, scopeKey(scope));
        clients.put(id, client);
        emitter.onCompletion(() -> remove(id));
        emitter.onTimeout(() -> remove(id));
        emitter.onError(e -> remove(id));
        try {
            // 与合并写线程共用同一把锁，避免初始化事件与并发推送交错写坏 SSE 帧
            synchronized (emitter) {
                emitter.send(SseEmitter.event().name("connected")
                        .data(Map.of("clientId", id, "time", System.currentTimeMillis())));
                // 心跳注释，保持连接活跃
                emitter.send(SseEmitter.event().comment("heartbeat"));
            }
        } catch (IOException | IllegalStateException e) {
            remove(id);
            return null;
        }
        log.info("SSE 客户端连接: {}, scope={}, 当前连接数={}", id, client.scopeKey, clients.size());
        return emitter;
    }

    @Override
    public void attach(DashboardObserver observer) { /* SseEmitter 即观察者，createEmitter 时已注册 */ }

    @Override
    public void detach(DashboardObserver observer) {
        remove(observer.id());
    }

    /** 广播推送（观察者模式 notify）：仅用于无范围的系统级事件 */
    @Override
    public void notifyObservers(Map<String, Object> data) {
        SseEvent event = new SseEvent("dashboard", data);
        clients.values().forEach(c -> enqueue(c, event));
    }

    /** 当前存在的范围分组（同 scope 的客户端只聚合一次） */
    public Map<String, DataScopeContext.Info> scopes() {
        Map<String, DataScopeContext.Info> groups = new LinkedHashMap<>();
        for (Client c : clients.values()) {
            groups.putIfAbsent(c.scopeKey, c.scope);
        }
        return groups;
    }

    /** 按范围分组推送大屏数据 */
    public void notifyGroup(String scopeKey, Map<String, Object> data) {
        SseEvent event = new SseEvent("dashboard", data);
        for (Client c : clients.values()) {
            if (c.scopeKey.equals(scopeKey)) {
                enqueue(c, event);
            }
        }
    }

    /**
     * 推送告警事件（独立事件名）。
     * 修复 P0-4：按连接的数据范围快照裁剪——ALL 全量；SELF 仅本人；NODE 因
     * alert_event 无归属列默认不推送（避免全量广播越权），开启 show-unassigned 后放行。
     */
    public void pushAlert(Map<String, Object> alert) {
        String alertUser = alert.get("userName") == null ? null : String.valueOf(alert.get("userName"));
        SseEvent event = new SseEvent("alert", alert);
        for (Client c : clients.values()) {
            if (visible(c.scope, alertUser)) {
                enqueue(c, event);
            }
        }
    }

    public int clientCount() {
        return clients.size();
    }

    private boolean visible(DataScopeContext.Info scope, String alertUser) {
        if (scope == null) {
            return true;
        }
        String s = scope.scope() == null ? "SELF" : scope.scope();
        if ("ALL".equals(s)) {
            return true;
        }
        if ("SELF".equals(s)) {
            return alertUser != null && alertUser.equals(scope.username());
        }
        // NODE：告警表暂无归属列，默认拒绝；显式放行未归属数据时才推送
        return showUnassigned;
    }

    /** 事件入队：队满丢最旧（最新快照优先），并确保同一连接只有一个写线程在排空 */
    private void enqueue(Client client, SseEvent event) {
        BlockingQueue<SseEvent> mailbox = client.mailbox;
        if (!mailbox.offer(event)) {
            mailbox.poll();
            mailbox.offer(event);
            metrics.increment("sse.overwritten");
        }
        if (client.flushing.compareAndSet(false, true)) {
            try {
                poolManager.getSsePool().submit(() -> drain(client));
            } catch (RejectedExecutionException e) {
                // 修复 P1-9：线程池饱和只丢本次事件，绝不移除连接（原实现会误删健康连接）
                client.flushing.set(false);
                metrics.increment("sse.dropped");
                log.warn("SSE 写线程池饱和，丢弃推送: client={}", client.id);
            }
        }
    }

    /** 合并写：排空该连接邮箱，串行写同一个 SseEmitter（输出流非线程安全） */
    private void drain(Client client) {
        try {
            SseEvent event;
            while ((event = client.mailbox.poll()) != null) {
                synchronized (client.emitter) {
                    client.emitter.send(SseEmitter.event().name(event.name()).data(event.payload()));
                }
                metrics.increment("sse.sent");
            }
        } catch (IOException | IllegalStateException e) {
            // 真正的连接断开/已关闭：清理该连接
            remove(client.id);
            log.debug("SSE 客户端断开: {}", client.id);
        } catch (RuntimeException e) {
            remove(client.id);
            log.warn("SSE 推送异常，关闭连接 {}: {}", client.id, e.getMessage());
        } finally {
            client.flushing.set(false);
            // 排空后若又有新事件入队且未抢到写标记，补一次调度，避免事件滞留
            if (!client.mailbox.isEmpty() && client.flushing.compareAndSet(false, true)) {
                try {
                    poolManager.getSsePool().submit(() -> drain(client));
                } catch (RejectedExecutionException e) {
                    client.flushing.set(false);
                    metrics.increment("sse.dropped");
                }
            }
        }
    }

    private void remove(String id) {
        Client client = clients.remove(id);
        if (client != null) {
            client.mailbox.clear();
            log.info("SSE 客户端移除: {}, 剩余连接数={}", id, clients.size());
        }
    }

    /** 范围分组键：同节点/同用户的连接共享一次聚合结果 */
    private static String scopeKey(DataScopeContext.Info scope) {
        if (scope == null) {
            return "ALL";
        }
        String s = scope.scope() == null ? "SELF" : scope.scope();
        return switch (s) {
            case "ALL" -> "ALL";
            case "NODE" -> "NODE|" + scope.nodeCode();
            default -> "SELF|" + scope.username();
        };
    }
}
