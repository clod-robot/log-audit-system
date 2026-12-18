package com.audit.normalizer.core;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.LocalDateTime;
import java.util.concurrent.atomic.AtomicReference;

/**
 * 【不可篡改水印】日志水印生成器
 *
 * <p>对「原始日志 + 解析器版本 + 事件时间」做 HMAC-SHA256（未配置密钥时退化为 SHA-256），
 * 生成 WM1-xxxx 水印。水印不修改原始日志正文，而是随标准化事件一同落库，
 * 用于后续取证比对：任意字段或原文被篡改都会导致水印校验失败。</p>
 *
 * <p>Mac 使用 ThreadLocal 复用，适配多线程解析；密钥热更新通过 AtomicReference 可见。</p>
 */
public final class WatermarkService {

    public static final String VERSION = "WM1";
    private static final String ALGORITHM = "HmacSHA256";

    private final AtomicReference<byte[]> secret = new AtomicReference<>();
    private final ThreadLocal<Mac> macHolder = ThreadLocal.withInitial(() -> {
        try {
            return Mac.getInstance(ALGORITHM);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("HMAC-SHA256 不可用", e);
        }
    });

    public WatermarkService(String secretKey) {
        setSecret(secretKey);
    }

    public void setSecret(String secretKey) {
        byte[] value = secretKey == null || secretKey.isBlank()
                ? null : secretKey.getBytes(StandardCharsets.UTF_8);
        secret.set(value);
        macHolder.remove();
    }

    /**
     * 生成水印
     *
     * @param raw    原始日志（截断后的最终文本）
     * @param parser 解析器名称
     * @param time   事件时间
     */
    public String mark(String raw, String parser, LocalDateTime time) {
        String payload = (raw == null ? "" : raw) + '\u0001'
                + (parser == null ? "" : parser) + '\u0001'
                + VERSION + '\u0001'
                + (time == null ? "" : time.toString());
        byte[] digest = digest(payload.getBytes(StandardCharsets.UTF_8));
        StringBuilder sb = new StringBuilder(VERSION.length() + 1 + 32);
        sb.append(VERSION).append('-');
        for (int i = 0; i < 16; i++) {
            sb.append(Character.forDigit((digest[i] >> 4) & 0xF, 16));
            sb.append(Character.forDigit(digest[i] & 0xF, 16));
        }
        return sb.toString();
    }

    /** 校验水印（供取证接口使用） */
    public boolean verify(String raw, String parser, LocalDateTime time, String expected) {
        return expected != null && expected.equals(mark(raw, parser, time));
    }

    private byte[] digest(byte[] payload) {
        byte[] key = secret.get();
        if (key == null) {
            return sha256(payload);
        }
        try {
            Mac mac = macHolder.get();
            mac.init(new SecretKeySpec(key, ALGORITHM));
            return mac.doFinal(payload);
        } catch (Exception e) {
            return sha256(payload);
        }
    }

    private static byte[] sha256(byte[] payload) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(payload);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 不可用", e);
        }
    }
}
