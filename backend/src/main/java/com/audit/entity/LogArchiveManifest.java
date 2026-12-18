package com.audit.entity;

import lombok.Data;

import java.io.Serializable;
import java.time.LocalDate;
import java.time.LocalDateTime;

/**
 * 归档清单（不可篡改链）
 *
 * <p>每个归档文件对应一条清单，记录压缩前后大小、SHA-256 校验和、前序链哈希与当前链哈希。
 * 清单只追加不修改（PURGED/VERIFIED 仅更新状态），配合哈希链可发现任意历史文件被替换或篡改。</p>
 */
@Data
public class LogArchiveManifest implements Serializable {

    private Long id;

    /** 归档唯一编号 ARC-yyyyMMdd-NNN */
    private String archiveId;

    /** 分区日期 */
    private LocalDate partitionDate;

    private String fileName;

    private String filePath;

    /** 原始日志条数 */
    private Long recordCount;

    /** 压缩前字节数 */
    private Long rawBytes;

    /** 压缩后字节数 */
    private Long compressedBytes;

    /** 压缩文件 SHA-256 */
    private String checksum;

    /** 前一条清单的链哈希 */
    private String prevHash;

    /** 当前链哈希 = SHA256(prevHash|checksum|archiveId) */
    private String chainHash;

    /** 压缩算法 */
    private String compression;

    /** 所在存储卷 */
    private String storageVolume;

    /** SEALED / VERIFIED / CORRUPTED / PURGED */
    private String status;

    /** NONE / DONE / FAILED */
    private String backupStatus;

    private String backupTarget;

    private LocalDateTime backupTime;

    private LocalDateTime createTime;
}