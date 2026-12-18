package com.audit.storage.lifecycle.backup;

import com.audit.storage.lifecycle.LifecycleStorageProperties;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.net.ftp.FTP;
import org.apache.commons.net.ftp.FTPClient;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;

/**
 * FTP 备份目标（主动/被动模式、二进制传输、大小校验）
 */
@Slf4j
public final class FtpBackupTarget implements BackupTarget {

    private final LifecycleStorageProperties.Backup config;

    public FtpBackupTarget(LifecycleStorageProperties.Backup config) {
        this.config = config;
    }

    @Override
    public String kind() {
        return "ftp";
    }

    @Override
    public String description() {
        return "ftp://" + config.getHost() + ":" + config.getPort() + config.getRemoteDir();
    }

    @Override
    public boolean upload(Path local, String remoteName, long size, String sha256) throws IOException {
        if (config.getHost() == null || config.getHost().isBlank()) {
            throw new IOException("FTP 主机未配置");
        }
        FTPClient ftp = new FTPClient();
        try {
            ftp.setConnectTimeout(config.getTimeoutMs());
            ftp.setDefaultTimeout(config.getTimeoutMs());
            ftp.setDataTimeout(Duration.ofMillis(config.getTimeoutMs()));
            ftp.connect(config.getHost(), config.getPort());
            if (!ftp.login(config.getUsername(), config.getPassword())) {
                throw new IOException("FTP 登录失败: " + ftp.getReplyString());
            }
            ftp.setFileType(FTP.BINARY_FILE_TYPE);
            ftp.enterLocalPassiveMode();
            enterRemoteDirectory(ftp, config.getRemoteDir());
            try (InputStream in = Files.newInputStream(local)) {
                if (!ftp.storeFile(remoteName, in)) {
                    throw new IOException("FTP 上传失败: " + ftp.getReplyString());
                }
            }
            if (config.isVerifyChecksum()) {
                // 修复：FTP SIZE 命令返回 long，用 int 接收时 >2GB 文件会回绕成负数，
                // 导致大小校验被静默跳过。
                long remoteSize = ftp.size(remoteName);
                if (remoteSize >= 0 && remoteSize != size) {
                    throw new IOException("FTP 文件大小校验失败: 本地 " + size + "，远端 " + remoteSize);
                }
            }
            ftp.logout();
            log.info("FTP 备份完成: {} -> {}{}", local.getFileName(), description(), remoteName);
            return true;
        } finally {
            if (ftp.isConnected()) {
                try {
                    ftp.disconnect();
                } catch (IOException e) {
                    log.debug("FTP 断开异常: {}", e.getMessage());
                }
            }
        }
    }

    /** 逐级创建并进入远端目录 */
    private void enterRemoteDirectory(FTPClient ftp, String remoteDir) throws IOException {
        if (remoteDir == null || remoteDir.isBlank()) {
            return;
        }
        for (String segment : remoteDir.split("/")) {
            if (segment.isBlank()) {
                continue;
            }
            if (!ftp.changeWorkingDirectory(segment)) {
                if (!ftp.makeDirectory(segment) || !ftp.changeWorkingDirectory(segment)) {
                    throw new IOException("FTP 创建目录失败: " + segment);
                }
            }
        }
    }
}
