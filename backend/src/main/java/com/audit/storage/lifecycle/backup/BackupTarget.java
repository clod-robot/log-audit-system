package com.audit.storage.lifecycle.backup;

import java.io.IOException;
import java.nio.file.Path;

/**
 * 【策略模式】备份目标
 *
 * <p>FTP / NFS / 本地目录统一抽象，便于按配置切换与扩展（如后续 SFTP、S3、OSS）。</p>
 */
public interface BackupTarget {

    /** 目标类型：ftp / nfs / local */
    String kind();

    /** 目标描述（写入清单，便于审计） */
    String description();

    /**
     * 上传并校验
     *
     * @param local      本地归档文件
     * @param remoteName 远端文件名
     * @param size       文件大小
     * @param sha256     文件 SHA-256
     * @return 是否成功
     */
    boolean upload(Path local, String remoteName, long size, String sha256) throws IOException;
}
