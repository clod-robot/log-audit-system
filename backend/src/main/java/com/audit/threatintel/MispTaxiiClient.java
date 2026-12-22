package com.audit.threatintel;

import com.audit.collector.cloud.CloudSecretCipher;
import com.audit.config.ThreatIntelProperties;
import com.audit.security.SsrfSafeHttpClient;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.util.HashMap;
import java.util.Map;

/**
 * MISP / TAXII 2.1 情报消费客户端。
 *
 * <p>URL 来自配置；API Key 支持 {@code gcm:} 密文（CloudSecretCipher），历史明文在读取时也走解密函数
 * 原样返回但绝不落日志。所有出站请求统一走 {@link SsrfSafeHttpClient}（DNS rebinding / 白名单防护），
 * 解析由纯 FeedParser 完成，结果走既有 importIocs 幂等入库。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class MispTaxiiClient {

    private final ThreatIntelProperties props;
    private final ThreatIntelService service;
    private final CloudSecretCipher cipher;

    /** 拉取 MISP 事件（feed_format=misp） */
    public int pullMisp() {
        return pull("MISP", props.isMispEnabled(), props.getMispUrl(), props.getMispApiKey(), "misp", "misp");
    }

    /** 拉取 TAXII 2.1 的 STIX Bundle（feed_format=taxii） */
    public int pullTaxii() {
        return pull("TAXII", props.isTaxiiEnabled(), props.getTaxiiUrl(), props.getTaxiiApiKey(), "taxii", "taxii");
    }

    private int pull(String name, boolean enabled, String url, String storedKey, String format, String source) {
        if (!enabled) throw new IllegalStateException(name + " 情报源未启用");
        if (url == null || url.isBlank()) throw new IllegalArgumentException(name + " 未配置地址");
        Map<String, String> headers = new HashMap<>();
        if (storedKey != null && !storedKey.isBlank()) {
            String key = decrypt(storedKey);
            if (!key.isBlank()) headers.put("Authorization", "Bearer " + key);
        }
        SsrfSafeHttpClient.HttpResult result = SsrfSafeHttpClient.request(
                url, "GET", null, headers, props.getPullTimeoutMs());
        if (result.statusCode() < 200 || result.statusCode() >= 300) {
            throw new IllegalStateException(name + " 返回 HTTP " + result.statusCode());
        }
        int count = service.importIocs(result.body(), format, null, source, null);
        log.info("{} 情报拉取完成: 导入 {} 条 IOC", name, count);
        return count;
    }

    private String decrypt(String stored) {
        try {
            return cipher.decrypt(stored);
        } catch (Exception e) {
            throw new IllegalStateException("情报源 API Key 解密失败，请检查加密配置", e);
        }
    }
}
