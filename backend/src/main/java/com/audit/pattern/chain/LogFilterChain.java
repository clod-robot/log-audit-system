package com.audit.pattern.chain;

import jakarta.annotation.PostConstruct;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;

/**
 * 【责任链模式】过滤器链
 * 按顺序串联：去重 -> 噪声过滤 -> 敏感脱敏 -> 字段补全。
 */
@Slf4j
@Component
public class LogFilterChain {

    /** Spring 自动注入所有 LogFilter 实现（责任链节点） */
    private final List<LogFilter> filters;

    public LogFilterChain(List<LogFilter> filters) {
        this.filters = new ArrayList<>(filters);
    }

    private static final Map<String, Integer> ORDER = Map.of(
            "dedup", 1, "noise", 2, "mask", 3, "enrich", 4);

    @PostConstruct
    public void init() {
        filters.sort(Comparator.comparingInt(f -> ORDER.getOrDefault(f.name(), 99)));
        log.info("日志过滤器链已装配: {}", filters.stream().map(LogFilter::name).toList());
    }

    public LogFilterChain register(LogFilter filter) {
        filters.add(filter);
        init();
        return this;
    }

    /** 应用过滤器链 */
    public List<Map<String, Object>> apply(List<Map<String, Object>> records) {
        return new Chain(0).doNext(records);
    }

    /** 传递给下一个过滤器的函数式接口 */
    @FunctionalInterface
    public interface ChainAware {
        List<Map<String, Object>> doNext(List<Map<String, Object>> records);
    }

    /** 内部链实现，维护当前索引 */
    private class Chain implements ChainAware {
        private final int index;
        Chain(int index) { this.index = index; }

        @Override
        public List<Map<String, Object>> doNext(List<Map<String, Object>> records) {
            if (index >= filters.size()) return records;
            return filters.get(index).doFilter(records, new Chain(index + 1)::doNext);
        }
    }
}
