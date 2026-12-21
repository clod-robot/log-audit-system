package com.audit.soar.action;

import org.springframework.stereotype.Component;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** 动作目录注册表：收集所有 SoarActionAdapter Bean，按 type 分发 */
@Component
public class SoarActionRegistry {

    private final Map<String, SoarActionAdapter> adapters;

    public SoarActionRegistry(List<SoarActionAdapter> list) {
        Map<String, SoarActionAdapter> m = new LinkedHashMap<>();
        for (SoarActionAdapter a : list) {
            m.put(a.type(), a);
        }
        this.adapters = Collections.unmodifiableMap(m);
    }

    public SoarActionAdapter get(String type) {
        return type == null ? null : adapters.get(type.trim().toUpperCase());
    }

    public Set<String> types() {
        return adapters.keySet();
    }
}
