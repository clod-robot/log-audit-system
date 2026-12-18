package com.audit.concurrent;

import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicLongArray;
import java.util.concurrent.atomic.AtomicReferenceArray;
import java.util.function.Consumer;

/**
 * 【多线程优化】无锁环形缓冲队列（Disruptor 风格）
 *
 * 容量必须是 2 的幂，用 & (capacity-1) 替代取模运算提升性能。
 *
 * 安全/正确性：采用「数据槽 + 序号槽」双数组，序号槽（AtomicLongArray）作为发布标记，
 * 生产者先写数据再写序号，消费者先读序号再读数据，volatile 读写建立 happens-before；
 * 相比每条记录包装 Entry 对象，消除了热路径上的对象分配与 GC 压力。
 */
@Slf4j
@Component
public class RingBuffer<T> {

    /** 槽位序号（发布标记）：seqs[i] == 期望序号 表示该槽位数据已可见 */
    private final AtomicLongArray seqs;
    private final AtomicReferenceArray<Object> slots;
    private final int capacity;
    private final int mask;
    /** 高水位唤醒信号：避免消费线程 5ms 忙轮询，降低空闲 CPU */
    private final Semaphore workSignal = new Semaphore(0);
    private static final int SIGNAL_THRESHOLD = 4096;
    /** 生产者序号（下一个可写位置） */
    private final AtomicLong writeSeq = new AtomicLong(0);
    /** 消费者已确认序号 */
    private final AtomicLong readSeq = new AtomicLong(0);

    public RingBuffer() { this(65536); } // 默认 64K 槽位

    public RingBuffer(int capacity) {
        if (capacity <= 0 || (capacity & (capacity - 1)) != 0) {
            throw new IllegalArgumentException("容量必须是2的幂");
        }
        this.capacity = capacity;
        this.mask = capacity - 1;
        this.slots = new AtomicReferenceArray<>(capacity);
        this.seqs = new AtomicLongArray(capacity);
        for (int i = 0; i < capacity; i++) {
            seqs.set(i, -1L);
        }
    }

    /**
     * 无锁发布（多生产者安全）
     * 通过 CAS 争抢写位置，避免全局锁
     */
    public boolean publish(T item) {
        if (item == null) {
            return false;
        }
        long seq;
        do {
            seq = writeSeq.get();
            // 判断环形缓冲是否已满（写序号 - 读序号 >= 容量）
            if (seq - readSeq.get() >= capacity) {
                return false; // 背压
            }
        } while (!writeSeq.compareAndSet(seq, seq + 1));

        // 双数组发布：先写数据槽，再写序号槽（均为 volatile 写）。
        // 使用方读取时先看序号相等，再读数据槽，happens-before 保证数据可见；
        // 同时避免每条日志创建 Entry 对象，显著降低 GC 压力。
        int index = (int) (seq & mask);
        slots.set(index, item);
        seqs.set(index, seq);
        // 仅每 256 次发布检查一次高水位，减少热路径上的 volatile 读
        if ((seq & 255L) == 0L && seq + 1 - readSeq.get() >= SIGNAL_THRESHOLD) {
            workSignal.release();
        }
        return true;
    }

    /** 等待高水位唤醒（消费线程使用），返回是否收到信号 */
    public boolean awaitWork(long timeoutMs) throws InterruptedException {
        return workSignal.tryAcquire(timeoutMs, TimeUnit.MILLISECONDS);
    }

    /** 丢弃积压的唤醒信号（每轮处理后调用，避免信号风暴） */
    public void clearSignals() {
        workSignal.drainPermits();
    }

    /**
     * 批量消费（消费者单线程 Drain）
     * @param batchSize 单批最大消费数
     * @param handler   批处理器
     * @return 实际消费数
     */
    @SuppressWarnings("unchecked")
    public int drain(int batchSize, Consumer<T> handler) {
        long r = readSeq.get();
        long w = writeSeq.get();
        int count = (int) Math.min(batchSize, w - r);
        int consumed = 0;
        for (int i = 0; i < count; i++) {
            int index = (int) ((r + i) & mask);
            // 序号不匹配说明生产者已占位但尚未写入数据（或尚未发布），本轮停止，下轮重试
            if (seqs.get(index) != r + i) {
                break;
            }
            Object item = slots.get(index);
            slots.set(index, null);
            seqs.set(index, -1L);
            if (item == null) {
                continue;
            }
            try {
                handler.accept((T) item);
            } catch (RuntimeException e) {
                // 单条处理异常不能阻塞整个缓冲区，否则 readSeq 永久卡死导致全部积压
                log.error("RingBuffer 消费异常，跳过该条记录: {}", e.getMessage(), e);
            }
            consumed++;
        }
        if (consumed > 0) {
            readSeq.addAndGet(consumed);
        }
        return consumed;
    }

    public long pending() { return writeSeq.get() - readSeq.get(); }

    public int capacity() { return capacity; }

    /** 监控：缓冲使用率 */
    public double usage() { return (double) pending() / capacity; }

}
