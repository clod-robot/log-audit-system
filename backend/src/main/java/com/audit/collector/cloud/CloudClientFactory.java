package com.audit.collector.cloud;

import org.springframework.stereotype.Component;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 云客户端工厂：按 provider 路由到具体实现。
 */
@Component
public class CloudClientFactory {

    private final Map<String, CloudProviderClient> clients = new LinkedHashMap<>();

    public CloudClientFactory(List<CloudProviderClient> beans) {
        for (CloudProviderClient c : beans) {
            clients.put(c.provider().toUpperCase(), c);
        }
    }

    public CloudProviderClient get(String provider) {
        if (provider == null) {
            return null;
        }
        return clients.get(provider.toUpperCase());
    }

    public CloudProviderClient require(String provider) {
        CloudProviderClient c = get(provider);
        if (c == null) {
            throw new IllegalArgumentException("不支持的云厂商: " + provider);
        }
        return c;
    }

    public Map<String, CloudProviderClient> all() {
        return clients;
    }
}
