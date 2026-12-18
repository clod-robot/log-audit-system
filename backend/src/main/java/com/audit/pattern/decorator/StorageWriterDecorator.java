package com.audit.pattern.decorator;

import lombok.RequiredArgsConstructor;

import java.util.List;
import java.util.Map;

/**
 * 【装饰器模式】装饰器基类
 */
@RequiredArgsConstructor
public abstract class StorageWriterDecorator implements StorageWriter {
    protected final StorageWriter delegate;

    @Override
    public String write(List<Map<String, Object>> records, String location) {
        return delegate.write(records, location);
    }
}
