package com.audit.pattern.compression;

import com.audit.config.StorageTierProperties;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Map;

/**
 * 【工厂模式】压缩编码器工厂
 * 根据配置选择压缩算法，对业务代码屏蔽具体实现。
 */
@Component
@RequiredArgsConstructor
public class CompressionFactory {

    private final List<CompressionEncoder> encoders;
    private final StorageTierProperties properties;

    /** 按算法名获取编码器 */
    public CompressionEncoder getEncoder(String algorithm) {
        return encoders.stream()
                .filter(e -> e.algorithm().equalsIgnoreCase(algorithm))
                .findFirst()
                .orElseThrow(() -> new IllegalArgumentException("未知压缩算法: " + algorithm));
    }

    /** 获取配置的默认编码器 */
    public CompressionEncoder getDefault() {
        return getEncoder(properties.getCompression());
    }

    /** 统一压缩入口 */
    public byte[] compress(List<Map<String, Object>> records) {
        return getDefault().compress(records);
    }
}
