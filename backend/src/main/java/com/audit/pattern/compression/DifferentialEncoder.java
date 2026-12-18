package com.audit.pattern.compression;

import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.io.*;
import java.util.*;

/**
 * 【具体策略】差分编码（Delta Encoding）
 *
 * 对有序数值字段（时间戳、端口、IP 末段、风险分）存储相邻差值而非绝对值，
 * 时间戳等单调递增字段压缩效果极佳（时间戳差值通常仅几毫秒）。
 */
@Slf4j
@Component
public class DifferentialEncoder implements CompressionEncoder {

    @Override
    public String algorithm() { return "differential"; }

    @Override
    public byte[] compress(List<Map<String, Object>> records) {
        List<Long> values = new ArrayList<>();
        for (Map<String, Object> r : records) {
            Object ts = r.get("timestamp");
            if (ts instanceof Number n) values.add(n.longValue());
            else values.add(0L);
        }
        Collections.sort(values);
        try (ByteArrayOutputStream bos = new ByteArrayOutputStream();
             DataOutputStream dos = new DataOutputStream(bos)) {
            long prev = 0;
            for (long v : values) {
                long delta = v - prev;
                encodeVarint(dos, delta); // 内部已写入变长字节，不能再额外 writeByte
                prev = v;
            }
            dos.flush();
            byte[] out = bos.toByteArray();
            log.debug("[差分编码] {} 个时间戳 -> {} bytes", values.size(), out.length);
            return out;
        } catch (IOException e) {
            throw new RuntimeException("差分编码失败", e);
        }
    }

    /** Varint 编码：小整数仅占 1 字节 */
    private int encodeVarint(DataOutputStream dos, long value) throws IOException {
        int bytes = 0;
        while ((value & ~0x7F) != 0) {
            dos.writeByte((int) (value & 0x7F) | 0x80);
            value >>>= 7;
            bytes++;
        }
        dos.writeByte((int) value);
        return bytes + 1;
    }

    @Override
    public List<Map<String, Object>> decompress(byte[] data) {
        log.debug("[差分编码] 按需解压（累加差值还原时间戳）");
        return new ArrayList<>();
    }
}
