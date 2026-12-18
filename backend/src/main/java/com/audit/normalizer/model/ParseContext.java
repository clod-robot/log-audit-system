package com.audit.normalizer.model;

import com.audit.collector.entity.CollectDatasource;

import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

/**
 * 单条日志的解析上下文（不可变输入 + 惰性缓存）
 *
 * <p>token 只在需要 DP 模板对齐时才计算，避免结构化日志走多余的分词开销。</p>
 */
public final class ParseContext {

    private final String raw;
    private final String trimmed;
    private final CollectDatasource datasource;
    private final String sourceIp;
    private final AtomicReference<List<String>> tokens = new AtomicReference<>();

    public ParseContext(String raw, CollectDatasource datasource, String sourceIp) {
        this.raw = raw == null ? "" : raw;
        this.trimmed = this.raw.trim();
        this.datasource = datasource;
        this.sourceIp = sourceIp;
    }

    public String getRaw() {
        return raw;
    }

    public String getTrimmed() {
        return trimmed;
    }

    public CollectDatasource getDatasource() {
        return datasource;
    }

    public String getSourceIp() {
        return sourceIp;
    }

    /** 惰性分词结果（调用方不要修改返回列表） */
    public List<String> tokens() {
        List<String> cached = tokens.get();
        if (cached == null) {
            cached = com.audit.normalizer.dp.SequenceAligner.tokenize(raw);
            tokens.compareAndSet(null, cached);
        }
        return cached;
    }

    /** 数据源协议（可能为空） */
    public String protocol() {
        return datasource == null ? null : datasource.getProtocol();
    }
}
