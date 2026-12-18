package com.audit.storage.lifecycle;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;

/**
 * 【哈希链】归档不可篡改校验工具
 *
 * <p>chainHash = SHA256(prevHash | checksum | archiveId)。
 * 任一历史归档被替换，其 checksum 变化会导致后续所有链哈希失配。</p>
 */
public final class HashChain {

    /** 链首前序哈希（64 个 0） */
    public static final String GENESIS = "0".repeat(64);

    private HashChain() {
    }

    public static String chain(String prevHash, String checksum, String archiveId) {
        String payload = (prevHash == null || prevHash.isBlank() ? GENESIS : prevHash)
                + "|" + (checksum == null ? "" : checksum)
                + "|" + (archiveId == null ? "" : archiveId);
        return sha256(payload.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }

    public static String sha256(byte[] data) {
        try {
            return hex(MessageDigest.getInstance("SHA-256").digest(data));
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 不可用", e);
        }
    }

    /** 流式计算文件 SHA-256，避免大文件全量载入内存 */
    public static String sha256(Path file) throws java.io.IOException {
        MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 不可用", e);
        }
        byte[] buffer = new byte[64 * 1024];
        try (InputStream in = Files.newInputStream(file)) {
            int read;
            while ((read = in.read(buffer)) > 0) {
                digest.update(buffer, 0, read);
            }
        }
        return hex(digest.digest());
    }

    public static String hex(byte[] data) {
        StringBuilder sb = new StringBuilder(data.length * 2);
        for (byte b : data) {
            sb.append(Character.forDigit((b >> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }
}
