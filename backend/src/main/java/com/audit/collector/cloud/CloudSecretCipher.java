package com.audit.collector.cloud;

import jakarta.annotation.PostConstruct;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * 云账号 AK/SK 加密存储（AES-256-GCM）。
 * 密钥来自 AUDIT_SECRET_KEY，缺省回退 JWT 密钥派生；两者都缺失时拒绝加密（不落明文）。
 */
@Slf4j
@Component
public class CloudSecretCipher {

    private static final String PREFIX = "gcm:";
    private static final int IV_LEN = 12;
    private static final int TAG_BITS = 128;

    @Value("${audit.secret-key:${AUDIT_SECRET_KEY:}}")
    private String secretKey;

    @Value("${audit.jwt.secret:}")
    private String jwtSecret;

    private SecretKeySpec key;
    private final SecureRandom random = new SecureRandom();

    @PostConstruct
    public void init() {
        String material = secretKey != null && !secretKey.isBlank() ? secretKey : jwtSecret;
        if (material == null || material.length() < 16) {
            log.warn("未配置 AUDIT_SECRET_KEY/JWT 密钥，云账号密钥将无法加密存储（保存会被拒绝）");
            return;
        }
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(material.getBytes(StandardCharsets.UTF_8));
            key = new SecretKeySpec(digest, "AES");
        } catch (Exception e) {
            log.error("初始化云账号加密密钥失败: {}", e.getMessage());
        }
    }

    public boolean available() {
        return key != null;
    }

    /** 加密；空值原样返回 */
    public String encrypt(String plain) {
        if (plain == null || plain.isEmpty()) {
            return plain;
        }
        if (key == null) {
            throw new IllegalStateException("缺少加密密钥，无法保存云账号密钥");
        }
        try {
            byte[] iv = new byte[IV_LEN];
            random.nextBytes(iv);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
            byte[] enc = cipher.doFinal(plain.getBytes(StandardCharsets.UTF_8));
            byte[] out = new byte[iv.length + enc.length];
            System.arraycopy(iv, 0, out, 0, iv.length);
            System.arraycopy(enc, 0, out, iv.length, enc.length);
            return PREFIX + Base64.getEncoder().encodeToString(out);
        } catch (Exception e) {
            throw new IllegalStateException("云账号密钥加密失败: " + e.getMessage(), e);
        }
    }

    /** 解密；历史明文（无前缀）原样返回，便于灰度迁移 */
    public String decrypt(String stored) {
        if (stored == null || stored.isEmpty() || !stored.startsWith(PREFIX)) {
            return stored;
        }
        if (key == null) {
            throw new IllegalStateException("缺少解密密钥，无法读取云账号密钥");
        }
        try {
            byte[] raw = Base64.getDecoder().decode(stored.substring(PREFIX.length()));
            byte[] iv = new byte[IV_LEN];
            System.arraycopy(raw, 0, iv, 0, IV_LEN);
            byte[] enc = new byte[raw.length - IV_LEN];
            System.arraycopy(raw, IV_LEN, enc, 0, enc.length);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
            return new String(cipher.doFinal(enc), StandardCharsets.UTF_8);
        } catch (Exception e) {
            throw new IllegalStateException("云账号密钥解密失败", e);
        }
    }
}
