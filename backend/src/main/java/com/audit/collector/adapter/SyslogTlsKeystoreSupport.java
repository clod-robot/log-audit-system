package com.audit.collector.adapter;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * Syslog TLS keystore 口令与文件权限支持。
 *
 * <p>不再使用源码内硬编码默认口令：优先使用配置/环境变量；未配置时在 keystore 同目录
 * 生成随机口令文件（仅属主可读写），重启后复用，避免明文口令写进源码或进程命令行。</p>
 */
public final class SyslogTlsKeystoreSupport {

    private static final SecureRandom RNG = new SecureRandom();
    private static final String SIDECAR_SUFFIX = ".pwd";

    private SyslogTlsKeystoreSupport() {
    }

    /**
     * 解析 keystore 口令：配置优先；否则读取/生成同目录 .pwd 文件。
     *
     * @throws IllegalStateException keystore 已存在但缺少口令文件（遗留部署需显式配置密码或重新生成证书）
     */
    public static char[] resolvePassword(String configured, Path keystorePath) {
        if (configured != null && !configured.isBlank()) {
            return configured.toCharArray();
        }
        Path pwdFile = sidecar(keystorePath);
        try {
            if (Files.exists(pwdFile)) {
                String value = Files.readString(pwdFile, StandardCharsets.UTF_8).trim();
                if (!value.isEmpty()) {
                    hardenOwnerOnly(pwdFile);
                    return value.toCharArray();
                }
            }
            if (Files.exists(keystorePath)) {
                throw new IllegalStateException("Syslog TLS keystore 已存在但未配置密码且缺少口令文件: " + pwdFile);
            }
            Path parent = keystorePath.toAbsolutePath().getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            byte[] raw = new byte[32];
            RNG.nextBytes(raw);
            String generated = Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
            try {
                Files.writeString(pwdFile, generated, StandardCharsets.UTF_8, StandardOpenOption.CREATE_NEW);
                hardenOwnerOnly(pwdFile);
                return generated.toCharArray();
            } catch (FileAlreadyExistsException race) {
                // 多实例/并发启动：复用已生成的口令
                String value = Files.readString(pwdFile, StandardCharsets.UTF_8).trim();
                if (value.isEmpty()) {
                    throw new IllegalStateException("Syslog TLS 口令文件为空: " + pwdFile);
                }
                hardenOwnerOnly(pwdFile);
                return value.toCharArray();
            }
        } catch (IllegalStateException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("解析 Syslog TLS keystore 口令失败: " + e.getMessage(), e);
        }
    }

    /** keystore/口令文件设为仅属主可读写（POSIX 0600；Windows 走 ACL 回退） */
    public static void hardenOwnerOnly(Path path) {
        if (path == null) {
            return;
        }
        try {
            try {
                Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"));
            } catch (UnsupportedOperationException e) {
                File f = path.toFile();
                f.setReadable(false, false);
                f.setReadable(true, true);
                f.setWritable(false, false);
                f.setWritable(true, true);
                f.setExecutable(false, false);
            }
        } catch (Exception ignored) {
            // 权限加固尽力而为，不影响主流程
        }
    }

    private static Path sidecar(Path keystorePath) {
        Path absolute = keystorePath.toAbsolutePath();
        Path fileName = absolute.getFileName();
        return absolute.resolveSibling((fileName == null ? "syslog-tls.p12" : fileName.toString()) + SIDECAR_SUFFIX);
    }
}
