package com.audit.pattern.compression;

import java.util.List;
import java.util.Map;

/**
 * 【策略模式 + 工厂模式产品接口】压缩编码器
 * 对结构化日志字段进行压缩，目标平均压缩率 30 倍以上。
 */
public interface CompressionEncoder {

    /** 算法名称 */
    String algorithm();

    /**
     * 压缩
     * @param records 结构化日志记录
     * @return 压缩后的字节数组
     */
    byte[] compress(List<Map<String, Object>> records);

    /**
     * 解压（按需解压，细粒度）
     */
    List<Map<String, Object>> decompress(byte[] data);

    /** 估算压缩率（原大小/压缩后大小） */
    default double compressionRatio(List<Map<String, Object>> records) {
        byte[] compressed = compress(records);
        return compressionRatio(records.stream().mapToLong(r -> r.toString().getBytes().length).sum(), compressed.length);
    }

    /** 用已算出的字节数计算压缩率，避免为了打日志把同一批数据压缩第二遍 */
    default double compressionRatio(long rawBytes, int compressedBytes) {
        return compressedBytes == 0 ? 0 : (double) rawBytes / compressedBytes;
    }
}
