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
 * NFS 备份目标：写入已挂载的 NFS 目录，并做 SHA-256 回读校验
 */
@Slf4j
public final class NfsBackupTarget implements BackupTarget {

    private final LifecycleStorageProperties.Backup config;

    public NfsBackupTarget(LifecycleStorageProperties.Backup config) {
        this.config = config;
    }

    @Override
    public String kind() {
        return "nfs";
    }

    @Override
    public String description() {
        return "nfs://" + config.getNfsPath();
    }

    @Override
    public boolean upload(Path local, String remoteName, long size, String sha256) throws IOException {
        if (config.getNfsPath() == null || config.getNfsPath().isBlank()) {
            throw new IOException("NFS 挂载点未配置");
        }
        if (remoteName == null || !remoteName.matches("[A-Za-z0-9][A-Za-z0-9._-]{0,127}")) {
            throw new IOException("NFS 备份文件名非法（仅允许字母/数字/._-，且不能包含路径分隔符）");
        }
        Path dir = Paths.get(config.getNfsPath()).toAbsolutePath().normalize();
        Files.createDirectories(dir);
        Path target = dir.resolve(remoteName).normalize();
        if (!target.startsWith(dir) || Files.isSymbolicLink(target)) {
            throw new IOException("NFS 备份路径越界或目标为符号链接");
        }
        Files.copy(local, target, StandardCopyOption.REPLACE_EXISTING);
        if (config.isVerifyChecksum()) {
            String copied = HashChain.sha256(target);
            if (!copied.equalsIgnoreCase(sha256)) {
                Files.deleteIfExists(target);
                throw new IOException("NFS 备份校验失败: 摘要不一致");
            }
            if (Files.size(target) != size) {
                throw new IOException("NFS 备份校验失败: 文件大小不一致");
            }
        }
        log.info("NFS 备份完成: {} -> {}", local.getFileName(), target);
        return true;
    }
}
