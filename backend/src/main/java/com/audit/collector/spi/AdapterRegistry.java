package com.audit.collector.spi;

import com.audit.collector.model.CollectProtocol;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.EnumMap;
import java.util.List;
import java.util.Map;

/**
 * 采集器注册中心（工厂 + 策略路由）
 */
@Slf4j
@Component
public class AdapterRegistry {

    private final Map<CollectProtocol, LogSourceAdapter> adapters = new EnumMap<>(CollectProtocol.class);

    public AdapterRegistry(List<LogSourceAdapter> beans) {
        for (LogSourceAdapter adapter : beans) {
            for (CollectProtocol p : adapter.protocols()) {
                LogSourceAdapter prev = adapters.put(p, adapter);
                if (prev != null) {
                    log.warn("采集协议 {} 存在多个适配器，已由 {} 覆盖 {}", p, adapter.getClass().getSimpleName(),
                            prev.getClass().getSimpleName());
                }
            }
        }
    }

    public LogSourceAdapter get(CollectProtocol protocol) {
        return protocol == null ? null : adapters.get(protocol);
    }

    public boolean supports(String protocol) {
        return adapters.containsKey(CollectProtocol.of(protocol));
    }
}
