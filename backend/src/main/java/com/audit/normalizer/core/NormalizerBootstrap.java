package com.audit.normalizer.core;

import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * 启动时把 audit.secret-key 注入范式化引擎，用于 HMAC 水印。
 *
 * <p>未配置密钥时水印退化为 SHA-256 指纹，仍可用于篡改比对。</p>
 */
@Slf4j
@Component
public class NormalizerBootstrap {

    public NormalizerBootstrap(@Value("${audit.secret-key:}") String secretKey) {
        NormalizationEngine.configureSecret(secretKey);
        log.info("日志范式化引擎已就绪：维度 {} 个，水印模式 {}", DimensionDictionary.size(),
                secretKey == null || secretKey.isBlank() ? "SHA-256" : "HMAC-SHA256");
    }
}
