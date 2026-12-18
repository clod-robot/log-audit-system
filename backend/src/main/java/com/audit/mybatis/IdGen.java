package com.audit.mybatis;

/**
 * 雪花 ID 生成器（自研实现，替代 MyBatis-Plus 的 IdWorker）。
 *
 * <p>结构：1 位符号 + 41 位毫秒时间戳 + 5 位数据中心 + 5 位机器号 + 12 位序列号。
 * 单节点每毫秒可产生 4096 个 ID；时钟回拨时直接等待，保证单调递增不重复。
 */
public final class IdGen {

    /** 2024-01-01 00:00:00 UTC 作为纪元，可用约 69 年 */
    private static final long EPOCH = 1704067200000L;
    private static final long WORKER_BITS = 5L;
    private static final long DATACENTER_BITS = 5L;
    private static final long SEQUENCE_BITS = 12L;

    private static final long MAX_WORKER = ~(-1L << WORKER_BITS);
    private static final long MAX_DATACENTER = ~(-1L << DATACENTER_BITS);
    private static final long SEQUENCE_MASK = ~(-1L << SEQUENCE_BITS);
    private static final long WORKER_SHIFT = SEQUENCE_BITS;
    private static final long DATACENTER_SHIFT = SEQUENCE_BITS + WORKER_BITS;
    private static final long TIMESTAMP_SHIFT = SEQUENCE_BITS + WORKER_BITS + DATACENTER_BITS;

    private static final long WORKER_ID = resolveWorkerId();
    private static final long DATACENTER_ID = resolveDatacenterId();

    private static long lastTimestamp = -1L;
    private static long sequence = 0L;

    private IdGen() {
    }

    /** 生成下一个 ID */
    public static synchronized long nextId() {
        return nextIdLocked();
    }

    /**
     * 批量预取 ID：整批只获取一次锁，避免批量插入时每个 ID 都竞争同一把监视器锁。
     */
    public static synchronized long[] nextIds(int count) {
        if (count <= 0) {
            return new long[0];
        }
        long[] ids = new long[count];
        for (int i = 0; i < count; i++) {
            ids[i] = nextIdLocked();
        }
        return ids;
    }

    /** 调用方必须持有 IdGen.class 锁 */
    private static long nextIdLocked() {
        long now = System.currentTimeMillis();
        if (now < lastTimestamp) {
            // 时钟回拨：等待追平，避免生成重复 ID
            long offset = lastTimestamp - now;
            if (offset > 5000L) {
                throw new IllegalStateException("系统时钟回拨超过 5 秒，拒绝生成 ID");
            }
            while (now < lastTimestamp) {
                Thread.onSpinWait();
                now = System.currentTimeMillis();
            }
        }
        if (now == lastTimestamp) {
            sequence = (sequence + 1) & SEQUENCE_MASK;
            if (sequence == 0L) {
                // 当前毫秒序列用尽，等待下一毫秒
                while (now <= lastTimestamp) {
                    Thread.onSpinWait();
                    now = System.currentTimeMillis();
                }
            }
        } else {
            sequence = 0L;
        }
        lastTimestamp = now;
        return ((now - EPOCH) << TIMESTAMP_SHIFT)
                | (DATACENTER_ID << DATACENTER_SHIFT)
                | (WORKER_ID << WORKER_SHIFT)
                | sequence;
    }

    /** 机器号：优先取环境变量，其次取主机名哈希，保证多节点不撞 */
    private static long resolveWorkerId() {
        String env = System.getenv("AUDIT_WORKER_ID");
        if (env != null && !env.isBlank()) {
            try {
                return Math.floorMod(Long.parseLong(env.trim()), MAX_WORKER + 1);
            } catch (NumberFormatException ignored) {
                // 配置非法时回退主机名哈希
            }
        }
        return Math.floorMod(hostHash(), MAX_WORKER + 1);
    }

    /** 数据中心号：默认 0，可用 AUDIT_DATACENTER_ID 覆盖 */
    private static long resolveDatacenterId() {
        String env = System.getenv("AUDIT_DATACENTER_ID");
        if (env != null && !env.isBlank()) {
            try {
                return Math.floorMod(Long.parseLong(env.trim()), MAX_DATACENTER + 1);
            } catch (NumberFormatException ignored) {
                // 忽略非法配置
            }
        }
        return 0L;
    }

    private static long hostHash() {
        try {
            return java.net.InetAddress.getLocalHost().getHostName().hashCode();
        } catch (Exception e) {
            return 1L;
        }
    }
}
