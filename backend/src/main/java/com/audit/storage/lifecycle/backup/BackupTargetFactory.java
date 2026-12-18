package com.audit.storage.lifecycle.backup;

import com.audit.storage.lifecycle.LifecycleStorageProperties;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

import java.util.Locale;

/**
 * 【工厂模式】按配置创建备份目标
 */
@Component
@RequiredArgsConstructor
public class BackupTargetFactory {

    private final LifecycleStorageProperties properties;

    public BackupTarget create() {
        LifecycleStorageProperties.Backup config = properties.getBackup();
        String type = config.getType() == null ? "local" : config.getType().trim().toLowerCase(Locale.ROOT);
        return switch (type) {
            case "ftp" -> new FtpBackupTarget(config);
            case "nfs" -> new NfsBackupTarget(config);
            default -> new LocalBackupTarget(config);
        };
    }
}
