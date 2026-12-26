package com.audit.collector.netflow;

import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongSupplier;

/**
 * NetFlow v9 / IPFIX 模板缓存：key = 导出器 sourceId + 模板 ID。
 *
 * <p>模板由对端下发，解析端只读取字段 ID/长度并执行有界解析；未知模板一律丢弃并计数，
 * 绝不猜测字段布局。REL-03：模板带 TTL（默认 30 分钟）与容量上限（全局默认 10000、
 * 单 exporter 默认 200），写入时惰性清理过期项并按 LRU 淘汰最久未访问模板，防止模板洪泛内存耗尽。</p>
 *
 * <p>读路径基于 ConcurrentHashMap 无锁读取；写入/淘汰在单一锁内串行，读多写少场景下开销可控。</p>
 */
public final class NetflowTemplateRegistry {

    /** 模板默认存活时间：30 分钟 */
    public static final long DEFAULT_TTL_MS = 30L * 60L * 1000L;
    /** 全局模板容量上限 */
    public static final int DEFAULT_MAX_TEMPLATES = 10_000;
    /** 单个 exporter（sourceId）模板容量上限 */
    public static final int DEFAULT_MAX_PER_EXPORTER = 200;

    private static final String KEY_TTL = "audit.netflow.template.ttl-ms";
    private static final String KEY_MAX = "audit.netflow.template.max-templates";
    private static final String KEY_MAX_PER_EXPORTER = "audit.netflow.template.max-per-exporter";

    /** fieldId -> 字段字节长度（按模板声明顺序保存） */
    public record Template(int sourceId, int templateId, Map<Integer, Integer> fields) {
        public int recordLength() {
            int n = 0;
            for (int len : fields.values()) n += len;
            return n;
        }
    }

    private static final class Entry {
        final Template template;
        volatile long lastAccessNanos;
        volatile long expireAtNanos;

        Entry(Template template, long nowNanos, long ttlNanos) {
            this.template = template;
            this.lastAccessNanos = nowNanos;
            this.expireAtNanos = nowNanos + ttlNanos;
        }
    }

    private final ConcurrentHashMap<String, Entry> templates = new ConcurrentHashMap<>();
    private final Object evictionLock = new Object();
    private final long ttlNanos;
    private final int maxTemplates;
    private final int maxPerExporter;
    private final LongSupplier nanoClock;
    private long lastSweepNanos;

    public NetflowTemplateRegistry() {
        this(readLong(KEY_TTL, DEFAULT_TTL_MS),
                (int) readLong(KEY_MAX, DEFAULT_MAX_TEMPLATES),
                (int) readLong(KEY_MAX_PER_EXPORTER, DEFAULT_MAX_PER_EXPORTER),
                System::nanoTime);
    }

    public NetflowTemplateRegistry(long ttlMillis, int maxTemplates, int maxPerExporter) {
        this(ttlMillis, maxTemplates, maxPerExporter, System::nanoTime);
    }

    /** 可注入时钟（测试用）：ttlMillis 为毫秒，nanoClock 需返回纳秒 */
    NetflowTemplateRegistry(long ttlMillis, int maxTemplates, int maxPerExporter, LongSupplier nanoClock) {
        this.ttlNanos = Math.max(1L, ttlMillis) * 1_000_000L;
        this.maxTemplates = Math.max(1, maxTemplates);
        this.maxPerExporter = Math.max(1, maxPerExporter);
        this.nanoClock = nanoClock;
        this.lastSweepNanos = nanoClock.getAsLong();
    }

    public void put(int sourceId, int templateId, Map<Integer, Integer> fields) {
        if (fields == null || fields.isEmpty()) {
            return;
        }
        String key = key(sourceId, templateId);
        long now = nanoClock.getAsLong();
        Template copy = new Template(sourceId, templateId, new LinkedHashMap<>(fields));
        synchronized (evictionLock) {
            maybeSweep(now);
            Entry old = templates.get(key);
            if (old != null && now < old.expireAtNanos) {
                templates.put(key, new Entry(copy, now, ttlNanos));
                return;
            }
            if (old != null) {
                templates.remove(key, old);
            }
            while (countForExporter(sourceId) >= maxPerExporter) {
                if (!evictOldest(sourceId)) break;
            }
            while (templates.size() >= maxTemplates) {
                if (!evictOldest(null)) break;
            }
            templates.put(key, new Entry(copy, now, ttlNanos));
        }
    }

    public Template get(int sourceId, int templateId) {
        String key = key(sourceId, templateId);
        Entry entry = templates.get(key);
        if (entry == null) {
            return null;
        }
        long now = nanoClock.getAsLong();
        if (now >= entry.expireAtNanos) {
            templates.remove(key, entry);
            return null;
        }
        entry.lastAccessNanos = now;
        return entry.template;
    }

    /** 清理全部过期模板，返回清理数量 */
    public int cleanupExpired() {
        long now = nanoClock.getAsLong();
        synchronized (evictionLock) {
            return sweepExpired(now);
        }
    }

    public int size() {
        return templates.size();
    }

    public void clear() {
        synchronized (evictionLock) {
            templates.clear();
        }
    }

    private void maybeSweep(long now) {
        long interval = Math.max(1_000_000L, ttlNanos / 2);
        if (templates.size() >= maxTemplates || now - lastSweepNanos >= interval) {
            sweepExpired(now);
        }
    }

    private int sweepExpired(long now) {
        int removed = 0;
        for (Map.Entry<String, Entry> e : templates.entrySet()) {
            if (now >= e.getValue().expireAtNanos && templates.remove(e.getKey(), e.getValue())) {
                removed++;
            }
        }
        lastSweepNanos = now;
        return removed;
    }

    private int countForExporter(int sourceId) {
        int n = 0;
        for (Entry e : templates.values()) {
            if (e.template.sourceId() == sourceId) n++;
        }
        return n;
    }

    /** 淘汰最久未访问的模板；exporter 为 null 表示全局淘汰 */
    private boolean evictOldest(Integer exporter) {
        String victimKey = null;
        Entry victim = null;
        for (Map.Entry<String, Entry> e : templates.entrySet()) {
            Entry candidate = e.getValue();
            if (exporter != null && candidate.template.sourceId() != exporter) continue;
            if (victim == null || candidate.lastAccessNanos < victim.lastAccessNanos) {
                victim = candidate;
                victimKey = e.getKey();
            }
        }
        return victimKey != null && templates.remove(victimKey, victim);
    }

    private static long readLong(String key, long defaultValue) {
        String raw = System.getProperty(key);
        if (raw == null || raw.isBlank()) {
            raw = System.getenv(key.replace('.', '_').replace('-', '_').toUpperCase(Locale.ROOT));
        }
        if (raw == null || raw.isBlank()) {
            return defaultValue;
        }
        try {
            long v = Long.parseLong(raw.trim());
            return v > 0 ? v : defaultValue;
        } catch (NumberFormatException e) {
            return defaultValue;
        }
    }

    private static String key(int sourceId, int templateId) {
        return sourceId + ":" + templateId;
    }
}
