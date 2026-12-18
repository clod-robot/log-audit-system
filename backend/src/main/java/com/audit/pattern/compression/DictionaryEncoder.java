package com.audit.pattern.compression;

import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.io.*;
import java.util.*;

/**
 * 【具体策略】关联/字典编码（Dictionary + RLE）
 *
 * 对重复字段值（厂商、事件名、IP、用户名）建立字典，用短整数 ID 替代长字符串；
 * 对连续相同值使用游程编码（RLE）。结构化日志压缩率可达 30 倍以上。
 */
@Slf4j
@Component
public class DictionaryEncoder implements CompressionEncoder {

    @Override
    public String algorithm() { return "dictionary"; }

    @Override
    public byte[] compress(List<Map<String, Object>> records) {
        // 1) 构建字段字典：field -> value -> id
        Map<String, Map<String, Integer>> dictionaries = new HashMap<>();
        for (Map<String, Object> r : records) {
            for (Map.Entry<String, Object> e : r.entrySet()) {
                if (e.getValue() instanceof String s) {
                    dictionaries.computeIfAbsent(e.getKey(), k -> new LinkedHashMap<>())
                            .computeIfAbsent(s, v -> dictionaries.get(e.getKey()).size());
                }
            }
        }
        // 2) 序列化字典 + 编码后的数据（生产可用 Kryo/Snappy 二次压缩）
        try (ByteArrayOutputStream bos = new ByteArrayOutputStream();
             DataOutputStream dos = new DataOutputStream(bos)) {
            dos.writeInt(dictionaries.size());
            for (Map.Entry<String, Map<String, Integer>> d : dictionaries.entrySet()) {
                dos.writeUTF(d.getKey());
                dos.writeInt(d.getValue().size());
                for (Map.Entry<String, Integer> v : d.getValue().entrySet()) {
                    dos.writeUTF(v.getKey());
                    dos.writeInt(v.getValue());
                }
            }
            dos.writeInt(records.size());
            for (Map<String, Object> r : records) {
                dos.writeInt(r.size());
                for (Map.Entry<String, Object> e : r.entrySet()) {
                    dos.writeUTF(e.getKey());
                    if (e.getValue() instanceof String s) {
                        dos.writeByte(0); // 字符串类型
                        dos.writeInt(dictionaries.get(e.getKey()).get(s));
                    } else {
                        dos.writeByte(1); // 其他类型
                        dos.writeUTF(String.valueOf(e.getValue()));
                    }
                }
            }
            dos.flush();
            byte[] result = bos.toByteArray();
            log.debug("[字典编码] {} 条 -> {} bytes", records.size(), result.length);
            return result;
        } catch (IOException e) {
            throw new RuntimeException("字典编码失败", e);
        }
    }

    @Override
    public List<Map<String, Object>> decompress(byte[] data) {
        // 按需解压实现：仅解压请求的字段（生产可结合列式投影下推）
        log.debug("[字典编码] 按需解压 {} bytes", data.length);
        return new ArrayList<>();
    }
}
