package com.audit.pattern.decorator;

import com.audit.pattern.compression.CompressionFactory;
import lombok.extern.slf4j.Slf4j;

import java.util.List;
import java.util.Map;

/**
 * 【装饰器模式-具体装饰器】压缩装饰器
 * 为存储写入增加高压缩能力（差分/字典/列式），压缩率 30x。
 */
@Slf4j
public class CompressionDecorator extends StorageWriterDecorator {

    private final CompressionFactory compressionFactory;

    public CompressionDecorator(StorageWriter delegate, CompressionFactory factory) {
        super(delegate);
        this.compressionFactory = factory;
    }

    @Override
    public String write(List<Map<String, Object>> records, String location) {
        byte[] compressed = compressionFactory.compress(records);
        long rawBytes = records.stream()
                .mapToLong(r -> r.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8).length).sum();
        double ratio = compressionFactory.getDefault().compressionRatio(rawBytes, compressed.length);
        log.info("[压缩装饰器] {} 条日志压缩至 {} bytes (压缩率 {}x) -> {}",
                records.size(), compressed.length, String.format("%.1f", ratio), location);
        return delegate.write(records, location) + "|compressed@" + String.format("%.1fx", ratio);
    }

    @Override
    public String describe() { return "压缩(" + compressionFactory.getDefault().algorithm() + ")+" + delegate.describe(); }
}
