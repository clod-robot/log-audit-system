package com.audit.pattern.decorator;

import lombok.extern.slf4j.Slf4j;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.List;
import java.util.Map;

/**
 * 【装饰器模式-具体装饰器】加密装饰器
 * 为归档层提供真实 AES-256-GCM 加密（机密性 + 完整性认证）。
 * 密钥通过环境变量 AUDIT_ARCHIVE_KEY（Base64 编码的 32 字节密钥）注入；
 * 未配置时抛出启动异常，绝不退回明文存储。
 * 密文格式：BASE64(12字节随机IV || 密文+16字节GCM Tag)
 */
@Slf4j
public class EncryptionDecorator extends StorageWriterDecorator {

    private static final int IV_LEN = 12;
    private static final int TAG_BITS = 128;

    public EncryptionDecorator(StorageWriter delegate) {
        super(delegate);
    }

    /** 惰性加载密钥：仅在真正归档写入时才要求配置，避免未启用归档时启动失败 */
    private byte[] loadKey() {
        String envKey = System.getenv("AUDIT_ARCHIVE_KEY");
        if (envKey == null || envKey.isBlank()) {
            throw new IllegalStateException("归档加密密钥未配置，请设置环境变量 AUDIT_ARCHIVE_KEY（Base64 编码的 32 字节密钥）。");
        }
        byte[] decoded;
        try {
            decoded = Base64.getDecoder().decode(envKey);
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException("AUDIT_ARCHIVE_KEY 不是合法的 Base64。", e);
        }
        if (decoded.length != 32) {
            throw new IllegalStateException("AUDIT_ARCHIVE_KEY 解码后必须为 32 字节（AES-256），当前为 " + decoded.length + " 字节。");
        }
        return decoded;
    }

    @Override
    public String write(List<Map<String, Object>> records, String location) {
        byte[] key = loadKey();
        String plaintext = records == null ? "" : records.toString();
        try {
            byte[] iv = new byte[IV_LEN];
            new SecureRandom().nextBytes(iv);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(TAG_BITS, iv));
            byte[] cipherText = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));

            byte[] payload = new byte[iv.length + cipherText.length];
            System.arraycopy(iv, 0, payload, 0, iv.length);
            System.arraycopy(cipherText, 0, payload, iv.length, cipherText.length);
            String encrypted = Base64.getEncoder().encodeToString(payload);

            // 委托底层写入密文（而非明文），并标注加密套件
            return delegate.write(List.of(Map.of("ciphertext", encrypted, "alg", "AES-256-GCM")), location);
        } catch (Exception e) {
            throw new IllegalStateException("归档数据加密失败，已中止写入（防止明文落盘）", e);
        }
    }

    @Override
    public String describe() { return "AES-256-GCM加密+" + delegate.describe(); }
}
