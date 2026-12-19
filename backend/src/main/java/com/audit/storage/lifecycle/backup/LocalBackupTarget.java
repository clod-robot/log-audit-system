package com.audit.storage.lifecycle.backup;

import com.audit.storage.lifecycle.HashChain;
import com.audit.storage.lifecycle.LifecycleStorageProperties;
import lombok.extern.slf4j.Slf4j;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;

/**
 * 本地目录备份目标（离线环境/单机部署的兜底方案）
 */
@Slf4j
public final class LocalBackupTarget implements BackupTarget {

    private final LifecycleStorageProperties.Backup config;

    public LocalBackupTarget(LifecycleStorageProperties.Backup config) {
        this.config = config;
    }

    @Override
    public String kind() {
        return "local";
    }

    @Override
    public String description() {
        return "file://" + config.getLocalDir();
    }

    @Override
    public boolean upload(Path local, String remoteName, long size, String sha256) throws IOException {
        if (remoteName == null || !remoteName.matches("[A-Za-z0-9][A-Za-z0-9._-]{0,127}")) {
            throw new IOException("本地备份文件名非法（仅允许字母/数字/._-，且不能包含路径分隔符）");
        }
        Path dir = Paths.get(config.getLocalDir()).toAbsolutePath().normalize();
        Files.createDirectories(dir);
        Path target = dir.resolve(remoteName).normalize();
        if (!target.startsWith(dir) || Files.isSymbolicLink(target)) {
            throw new IOException("本地备份路径越界或目标为符号链接");
        }
        Files.copy(local, target, StandardCopyOption.REPLACE_EXISTING);
        if (config.isVerifyChecksum() && !HashChain.sha256(target).equalsIgnoreCase(sha256)) {
            Files.deleteIfExists(target);
            throw new IOException("本地备份校验失败: 摘要不一致");
        }
        log.info("本地备份完成: {} -> {}", local.getFileName(), target);
        return true;
    }
}
