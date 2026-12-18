package com.audit.pattern.template;

import com.audit.pattern.chain.LogFilterChain;
import com.audit.pattern.compression.CompressionFactory;
import com.audit.pattern.strategy.StorageTierContext;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;

import java.util.List;
import java.util.Map;

/**
 * 【模板方法模式】日志处理管道
 *
 * 定义日志处理的固定算法骨架（final process），各步骤由子类/协作对象实现：
 *   parse(解析) -> filter(过滤) -> normalize(规范化) -> compress(压缩) -> store(分层存储) -> index(延迟索引)
 * 钩子方法（beforeProcess/afterProcess）允许子类扩展而不改变算法结构。
 */
@Slf4j
@RequiredArgsConstructor
public abstract class AbstractLogPipeline {

    protected final StorageTierContext tierContext;
    protected final CompressionFactory compressionFactory;
    protected final LogFilterChain filterChain;

    /** 模板方法：固定处理流程（final 防止子类改变算法骨架） */
    public final ProcessResult process(RawLogBatch batch) {
        beforeProcess(batch);
        long t0 = System.currentTimeMillis();

        List<Map<String, Object>> parsed = parse(batch);
        List<Map<String, Object>> filtered = filter(parsed);
        List<Map<String, Object>> normalized = normalize(filtered);

        byte[] compressed = null;
        if (isCompressionEnabled()) {
            compressed = compressionFactory.compress(normalized);
            long rawBytes = normalized.stream()
                    .mapToLong(r -> r.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8).length).sum();
            // 复用已压缩结果，避免为了日志再压缩一遍
            log.debug("压缩完成，压缩率 {}x", String.format("%.1f",
                    compressionFactory.getDefault().compressionRatio(rawBytes, compressed.length)));
        }

        String location = store(batch.ageDays(), batch.stream(), normalized, compressed);
        afterStore(location, normalized);
        asyncIndex(location, normalized); // 延迟索引：非核心字段异步构建

        long cost = System.currentTimeMillis() - t0;
        afterProcess(batch, cost);
        return new ProcessResult(location, normalized.size(), cost, compressed != null ? compressed.length : 0);
    }

    // ---------- 抽象步骤（子类必须实现） ----------
    protected abstract List<Map<String, Object>> parse(RawLogBatch batch);

    protected abstract List<Map<String, Object>> normalize(List<Map<String, Object>> records);

    // ---------- 默认步骤 ----------
    protected List<Map<String, Object>> filter(List<Map<String, Object>> records) {
        return filterChain.apply(records);
    }

    protected String store(int ageDays, String stream,
                           List<Map<String, Object>> records, byte[] compressed) {
        return tierContext.write(ageDays, stream, records);
    }

    protected boolean isCompressionEnabled() { return true; }

    /** 钩子方法 */
    protected void beforeProcess(RawLogBatch batch) {}
    protected void afterStore(String location, List<Map<String, Object>> records) {}
    protected void afterProcess(RawLogBatch batch, long costMs) {
        log.info("日志管道处理完成: {} 条, 耗时 {}ms", batch.size(), costMs);
    }

    /** 延迟索引（代理模式实现，此处留钩子） */
    protected void asyncIndex(String location, List<Map<String, Object>> records) {}

    /** 原始日志批次 */
    public record RawLogBatch(int ageDays, String stream, List<String> rawLines) {
        public int size() { return rawLines.size(); }
    }

    /** 处理结果 */
    public record ProcessResult(String location, int count, long costMs, int compressedBytes) {}
}
