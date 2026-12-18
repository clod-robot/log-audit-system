package com.audit.pattern.proxy;

import com.audit.concurrent.ThreadPoolManager;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * 【代理模式】延迟索引构建代理
 *
 * 核心字段（时间/IP/等级）同步建索引保证实时查询；
 * 非核心字段（扩展 JSON、地理信息）通过代理异步延迟建索引，
 * 避开写入高峰，索引实时性让位于写入吞吐量（PB 级场景合理权衡）。
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class IndexWriterProxy {

    private final ThreadPoolManager poolManager;

    /** 同步构建核心字段索引 */
    public void buildCoreIndex(String location, List<Map<String, Object>> records) {
        log.debug("[核心索引] 同步构建 {} 条（时间/IP/等级）", records.size());
    }

    /** 延迟构建非核心字段索引（代理：异步、攒批、低峰执行） */
    public CompletableFuture<Void> buildExtendedIndexAsync(String location, List<Map<String, Object>> records) {
        return CompletableFuture.runAsync(() -> {
            log.debug("[延迟索引] 异步构建扩展字段索引 {} 条 -> {}", records.size(), location);
            // 生产：对 extraJson/geo 字段调用 ES update_by_query 或独立索引
        }, poolManager.getIndexPool());
    }

    /** 虚拟代理：返回懒加载的索引构建器，真正需要时才执行 */
    public IndexBuilder lazyBuilder(String location, List<Map<String, Object>> records) {
        return new LazyIndexBuilder(location, records, this);
    }

    public interface IndexBuilder { void build(); }

    private static class LazyIndexBuilder implements IndexBuilder {
        private final String location;
        private final List<Map<String, Object>> records;
        private final IndexWriterProxy proxy;
        private final AtomicBoolean built = new AtomicBoolean(false);

        LazyIndexBuilder(String location, List<Map<String, Object>> records, IndexWriterProxy proxy) {
            this.location = location; this.records = records; this.proxy = proxy;
        }

        @Override
        public void build() {
            // CAS 保证并发调用只构建一次（volatile check-then-act 会重复构建索引）
            if (built.compareAndSet(false, true)) {
                proxy.buildCoreIndex(location, records);
                proxy.buildExtendedIndexAsync(location, records);
            }
        }
    }
}
