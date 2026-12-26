package com.audit.normalizer.aggregate;

import com.audit.collector.model.NormalizedLogEvent;
import jakarta.annotation.PreDestroy;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.LongAdder;

/**
 * 【并发 + 算法】重复日志内容聚合器
 *
 * <p>目标：同一窗口内「结构相同、仅变量取值不同」的日志只落一条，重复次数累计到
 * {@code repeat_count}，最近一次出现时间记录到 {@code last_time}，避免噪声把存储与检索淹没。</p>
 *
 * <p>实现要点：</p>
 * <ul>
 *   <li>指纹算法：{@link MessageTemplateizer} 做 O(n) 模板化，再对「日志类型 + 关键维度 + 模板」
 *       做增量 FNV-1a + MurmurHash3 fmix64 雪崩混合，全程不拼接字符串，避免每条日志一次大对象分配；</li>
 *   <li>并发控制：无锁 CAS 循环（{@code putIfAbsent}/{@code replace}），失败重读后要么命中同窗口桶、
 *       要么完成替换；不引入 lambda 与 AtomicReference，减少高 QPS 下的分配与逃逸；</li>
 *   <li>计数使用 {@link LongAdder}，降低高并发下的 CAS 争用；</li>
 *   <li>内存有界：超过 {@code maxKeys} 时先清理过期窗口，仍超限则整体重置并计数告警；</li>
 *   <li>安全策略：高危日志（threatLevel ≥ 4）不参与聚合，保证攻击证据逐条可追溯。</li>
 * </ul>
 *
 * <p>设计模式：策略/装饰者（在入湖管道前置分类，不改变下游持久化契约）。</p>
 */
@Slf4j
@Component
public class LogAggregator {

    /**
     * 聚合结果。
     *
     * @param duplicate   是否命中已有窗口（重复项）
     * @param eventId     本条应使用的事件 ID：重复项为窗口 leader 的 ID，首条为自身/新生成 ID
     * @param fingerprint 聚合指纹（与 Kafka 分区键同源，便于同窗口有序消费）
     */
    public record Outcome(boolean duplicate, String eventId, long fingerprint) {
    }

    /** 窗口桶：leader 事件 ID + 窗口起始时间 */
    private static final class Bucket {
        final String leaderEventId;
        final long startMillis;

        Bucket(String leaderEventId, long startMillis) {
            this.leaderEventId = leaderEventId;
            this.startMillis = startMillis;
        }
    }

    /** 聚合窗口（秒），0 表示关闭聚合；可通过系统设置热更新 */
    private volatile int windowSeconds = 60;
    /** 最大跟踪指纹数，防止异常流量打爆内存 */
    private volatile int maxKeys = 200_000;
    /** 高危及以上日志不聚合 */
    private static final int NO_AGGREGATE_LEVEL = 4;
    private static final long FNV_OFFSET = 0xcbf29ce484222325L;
    private static final long FNV_PRIME = 0x100000001b3L;
    /** 空值分隔盐：区分「字段缺失」与「空字符串」 */
    private static final long NULL_SALT = 0x9e3779b97f4a7c15L;

    private final ConcurrentHashMap<Long, Bucket> buckets = new ConcurrentHashMap<>(4096);
    private final LongAdder leaders = new LongAdder();
    private final LongAdder duplicates = new LongAdder();
    private final LongAdder evicted = new LongAdder();
    private final LongAdder resets = new LongAdder();
    /** 上次容量清理时间：容量超限时限制为每秒最多清理一次，避免满负载下每条日志都做 O(n) 扫描 */
    private volatile long lastEvictAt;

    /** 系统设置热更新：聚合窗口（秒） */
    public void setWindowSeconds(int seconds) {
        this.windowSeconds = Math.max(0, Math.min(3600, seconds));
        log.info("日志重复聚合窗口已更新: {}s", this.windowSeconds);
    }

    /** 系统设置热更新：最大跟踪指纹数 */
    public void setMaxKeys(int keys) {
        this.maxKeys = Math.max(1000, Math.min(2_000_000, keys));
        log.info("日志聚合最大指纹数已更新: {}", this.maxKeys);
    }

    public int getWindowSeconds() {
        return windowSeconds;
    }

    /**
     * 对统一事件做聚合判定，并把最终事件 ID 回写到事件对象。
     */
    public Outcome classify(NormalizedLogEvent event) {
        if (event == null) {
            return new Outcome(false, null, 0L);
        }
        Outcome outcome = classify(event.getEventId(),
                event.getLogType(), event.getVendor(), event.getProduct(),
                event.getEventName(), event.getEventCategory(),
                event.getSourceIp(), event.getDestIp(), event.getUserName(), event.getHostName(),
                event.getThreatLevel(), event.getMessage(), event.getRawMessage());
        event.setEventId(outcome.eventId());
        return outcome;
    }

    /**
     * 通用聚合判定（供未经 IngestPipeline 的旁路复用，如 Syslog RingBuffer 通道）。
     *
     * @return duplicate=false 表示本条是窗口内首条（正常落库）；
     *         duplicate=true 表示与窗口内已有日志重复，调用方应复用返回的 eventId 落库，
     *         由落库层累加 repeat_count。
     */
    public Outcome classify(String eventId, String logType, String vendor, String product,
                            String eventName, String eventCategory, String sourceIp, String destIp,
                            String userName, String hostName, Integer threatLevel,
                            String message, String rawMessage) {
        String id = (eventId == null || eventId.isBlank())
                ? UUID.randomUUID().toString().replace("-", "")
                : eventId;
        // 关闭聚合 / 高危证据日志：不聚合，也无需做模板化与指纹计算（省掉每条一次模板扫描）
        if (windowSeconds <= 0 || (threatLevel != null && threatLevel >= NO_AGGREGATE_LEVEL)) {
            leaders.increment();
            return new Outcome(false, id, 0L);
        }

        long now = System.currentTimeMillis();
        long windowMs = windowSeconds * 1000L;
        if (buckets.size() > maxKeys && now - lastEvictAt > 1000L) {
            lastEvictAt = now;
            evictExpired(now, windowMs);
            if (buckets.size() > maxKeys) {
                buckets.clear();
                resets.increment();
                log.warn("日志聚合指纹数超过上限 {}，已重置窗口池", maxKeys);
            }
        }

        long fp = fingerprint(logType, vendor, product, eventName, eventCategory,
                sourceIp, destIp, userName, hostName, threatLevel, message, rawMessage);
        // 无锁 CAS：命中同窗口桶直接累加；否则尝试替换为新的 leader 桶
        while (true) {
            Bucket bucket = buckets.get(fp);
            if (bucket != null && now - bucket.startMillis < windowMs) {
                duplicates.increment();
                return new Outcome(true, bucket.leaderEventId, fp);
            }
            Bucket created = new Bucket(id, now);
            boolean installed = bucket == null
                    ? buckets.putIfAbsent(fp, created) == null
                    : buckets.replace(fp, bucket, created);
            if (installed) {
                leaders.increment();
                return new Outcome(false, id, fp);
            }
            // 竞争失败：重读一次（大概率已被其它线程建立为同窗口桶）
        }
    }

    /** 增量指纹：逐字段 FNV-1a，最后做一次 64 位雪崩混合；不拼接大字符串 */
    private static long fingerprint(String logType, String vendor, String product,
                                    String eventName, String eventCategory,
                                    String sourceIp, String destIp, String userName, String hostName,
                                    Integer threatLevel, String message, String rawMessage) {
        String template = MessageTemplateizer.template(
                message != null && !message.isEmpty() ? message : rawMessage);
        long hash = FNV_OFFSET;
        hash = fnv(hash, logType);
        hash = fnv(hash, vendor);
        hash = fnv(hash, product);
        hash = fnv(hash, eventName);
        hash = fnv(hash, eventCategory);
        hash = fnv(hash, sourceIp);
        hash = fnv(hash, destIp);
        hash = fnv(hash, userName);
        hash = fnv(hash, hostName);
        hash = fnv(hash, threatLevel);
        hash = fnv(hash, template);
        return mix64(hash);
    }

    private static long fnv(long hash, Integer value) {
        // 直接混入整型，省去每条日志一次 String.valueOf 分配
        if (value == null) {
            return hash ^ NULL_SALT;
        }
        hash ^= value;
        return hash ^ NULL_SALT;
    }

    private static long fnv(long hash, String value) {
        if (value == null) {
            return hash ^ NULL_SALT;
        }
        for (int i = 0; i < value.length(); i++) {
            hash ^= value.charAt(i);
            hash *= FNV_PRIME;
        }
        // 字段分隔，避免 ("ab","c") 与 ("a","bc") 产生同指纹
        return hash ^ NULL_SALT;
    }

    /** MurmurHash3 fmix64：雪崩混合，保证低位也均匀（桶索引依赖低位） */
    private static long mix64(long hash) {
        hash ^= hash >>> 33;
        hash *= 0xff51afd7ed558ccdL;
        hash ^= hash >>> 33;
        hash *= 0xc4ceb9fe1a85ec53L;
        hash ^= hash >>> 33;
        return hash;
    }

    /** 兼容工具方法：字符串 64 位哈希（测试/诊断用） */
    static long hash64(String value) {
        return mix64(fnv(FNV_OFFSET, value));
    }

    /** 定时清理过期窗口（默认 30s），避免短命指纹长期占用内存 */
    @Scheduled(fixedDelay = 30_000L, initialDelay = 30_000L)
    public void sweep() {
        // FUN-03 角色矩阵：both（聚合窗口为进程内内存态，任何接收日志的进程都需清理过期桶）
        int removed = evictExpired(System.currentTimeMillis(), windowSeconds * 1000L);
        if (removed > 0) {
            evicted.add(removed);
        }
    }

    private int evictExpired(long now, long windowMs) {
        if (buckets.isEmpty()) {
            return 0;
        }
        int before = buckets.size();
        buckets.entrySet().removeIf(entry -> now - entry.getValue().startMillis >= Math.max(windowMs, 1000L));
        return before - buckets.size();
    }

    @PreDestroy
    public void clear() {
        buckets.clear();
    }

    /** 运行指标（供 /normalize/stats 展示与容量评估） */
    public Map<String, Object> stats() {
        long leaderCount = leaders.sum();
        long duplicateCount = duplicates.sum();
        long total = leaderCount + duplicateCount;
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("windowSeconds", windowSeconds);
        m.put("maxKeys", maxKeys);
        m.put("activeKeys", buckets.size());
        m.put("leaders", leaderCount);
        m.put("duplicates", duplicateCount);
        m.put("suppressedRate", total == 0 ? "0.0%"
                : String.format(Locale.ROOT, "%.1f%%", duplicateCount * 100.0 / total));
        m.put("evicted", evicted.sum());
        m.put("resets", resets.sum());
        return m;
    }
}
