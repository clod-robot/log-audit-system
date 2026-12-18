package com.audit.pattern.decorator;

import java.util.List;
import java.util.Map;

/**
 * 【装饰器模式】存储写入组件接口
 * 通过装饰器叠加压缩、加密、校验等横切能力，避免继承爆炸。
 */
public interface StorageWriter {
    String write(List<Map<String, Object>> records, String location);
    String describe();
}
