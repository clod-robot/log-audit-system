package com.audit.storage.lifecycle;

import jakarta.validation.Valid;
import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;
import org.springframework.validation.annotation.Validated;

import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * 全生命周期存储配置（audit.lifecycle.*）
 *
 * <p>留存周期强制不低于 180 天，满足《网络安全法》第二十一条“网络日志留存不少于六个月”的强制要求。
 * 即使配置误填更小值，也会被 {@link #effectiveRetentionDays()} 抬升到法定下限。</p>
 */
@Validated
@Data
@Component
@ConfigurationProperties(prefix = "audit.lifecycle")
public class LifecycleStorageProperties {

    /** 法定最短留存天数：6 个月 */
    public static final int LEGAL_MIN_RETENTION_DAYS = 180;

    /** 是否开启定时归档 */
    private boolean archiveEnabled = true;

    /** 主归档目录（未配置 volumes 时使用） */
    @NotBlank(message = "audit.lifecycle.archive-dir 不能为空")
    private String archiveDir = "./data/archive";

    /** 可扩容的存储卷列表（多盘/分布式挂载点），写入时自动选择剩余空间最大者 */
    private List<String> volumes = new ArrayList<>();

    /** 在线扩容允许创建的根目录白名单（绝对路径，逗号分隔） */
    private List<String> allowedVolumeRoots = new ArrayList<>();

    /** 配置的留存天数（最终生效值不低于 180） */
    @Min(value = 1, message = "audit.lifecycle.retention-days 必须 >= 1")
    @Max(value = 36500, message = "audit.lifecycle.retention-days 不能超过 36500")
    private int retentionDays = 180;

    /** GZIP 压缩级别 1~9 */
    @Min(value = 1, message = "audit.lifecycle.gzip-level 必须在 1~9 之间")
    @Max(value = 9, message = "audit.lifecycle.gzip-level 必须在 1~9 之间")
    private int gzipLevel = 6;

    /** 单批读取日志条数 */
    @Min(value = 1, message = "audit.lifecycle.batch-size 必须 >= 1")
    @Max(value = 100000, message = "audit.lifecycle.batch-size 不能超过 100000")
    private int batchSize = 5000;

    /** 并行压缩/序列化分片数 */
    @Min(value = 1, message = "audit.lifecycle.parallel-chunks 必须 >= 1")
    @Max(value = 64, message = "audit.lifecycle.parallel-chunks 不能超过 64")
    private int parallelChunks = 4;

    /** 单次调度最多补归档的天数，避免一次性回补拖垮磁盘 */
    @Min(value = 1, message = "audit.lifecycle.max-archive-days-per-run 必须 >= 1")
    @Max(value = 365, message = "audit.lifecycle.max-archive-days-per-run 不能超过 365")
    private int maxArchiveDaysPerRun = 7;

    /** 归档调度 Cron */
    @NotBlank(message = "audit.lifecycle.archive-cron 不能为空")
    private String archiveCron = "0 30 2 * * ?";

    @Valid
    @NotNull
    private Backup backup = new Backup();

    @Valid
    @NotNull
    private Capacity capacity = new Capacity();

    /** 生效留存天数：强制 ≥ 法定下限 */
    public int effectiveRetentionDays() {
        return Math.max(LEGAL_MIN_RETENTION_DAYS, retentionDays);
    }

    /** 全部候选存储根目录（volumes 优先，archiveDir 兜底） */
    public List<String> allRoots() {
        Set<String> roots = new LinkedHashSet<>();
        if (volumes != null) {
            for (String volume : volumes) {
                if (volume != null && !volume.isBlank()) {
                    roots.add(volume.trim());
                }
            }
        }
        if (archiveDir != null && !archiveDir.isBlank()) {
            roots.add(archiveDir.trim());
        }
        return new ArrayList<>(roots);
    }

    /**
     * 在线扩容允许的根目录：显式白名单 + 已配置的存储卷 + 主归档目录的父目录
     * （例如 archive-dir=./data/archive 时允许在 ./data 下新增卷）。
     */
    public List<String> effectiveAllowedVolumeRoots() {
        Set<String> roots = new LinkedHashSet<>();
        if (allowedVolumeRoots != null) {
            for (String root : allowedVolumeRoots) {
                if (root != null && !root.isBlank()) {
                    roots.add(root.trim());
                }
            }
        }
        roots.addAll(allRoots());
        try {
            if (archiveDir != null && !archiveDir.isBlank()) {
                Path archive = Paths.get(archiveDir.trim()).toAbsolutePath().normalize();
                if (archive.getParent() != null) {
                    roots.add(archive.getParent().toString());
                }
            }
        } catch (InvalidPathException ignored) {
            // 非法 archiveDir 由启动期校验兜底
        }
        return new ArrayList<>(roots);
    }

    /**
     * 归档清单路径约束：解析并归一化后必须落在已配置的归档存储卷内，
     * 防止清单被篡改（或历史脏数据）时通过 verify/restore/backup/purge 读取或删除任意本地文件。
     *
     * @throws IllegalArgumentException 路径为空、非法或越出存储根目录
     */
    public Path requireStorageFile(String rawPath) {
        if (rawPath == null || rawPath.isBlank()) {
            throw new IllegalArgumentException("存储路径为空");
        }
        if (rawPath.indexOf('\0') >= 0) {
            throw new IllegalArgumentException("存储路径包含非法字符");
        }
        Path file;
        try {
            file = Paths.get(rawPath).toAbsolutePath().normalize();
        } catch (InvalidPathException e) {
            throw new IllegalArgumentException("存储路径非法");
        }
        for (String root : allRoots()) {
            try {
                Path rootPath = Paths.get(root).toAbsolutePath().normalize();
                if (!file.startsWith(rootPath)) {
                    continue;
                }
                // 文件存在时按真实路径二次校验，阻止归档根目录内软链接逃逸
                if (Files.exists(file)) {
                    Path realRoot = Files.exists(rootPath) ? rootPath.toRealPath() : rootPath;
                    if (!file.toRealPath().startsWith(realRoot)) {
                        continue;
                    }
                }
                return file;
            } catch (Exception ignored) {
                // 当前根目录不可解析则尝试下一个
            }
        }
        throw new IllegalArgumentException("存储路径越界（必须位于配置的归档存储卷内）");
    }

    @Data
    public static class Backup {
        private boolean enabled = false;
        /** ftp / nfs / local */
        @Pattern(regexp = "(?i)^(local|ftp|nfs)$", message = "audit.lifecycle.backup.type 仅支持 local / ftp / nfs")
        private String type = "local";
        private String host = "";
        @Min(value = 1, message = "audit.lifecycle.backup.port 必须在 1~65535 之间")
        @Max(value = 65535, message = "audit.lifecycle.backup.port 必须在 1~65535 之间")
        private int port = 21;
        private String username = "";
        private String password = "";
        private String remoteDir = "/audit-backup";
        /** NFS 挂载点（Linux 上挂载后的本地目录） */
        private String nfsPath = "";
        /** 本地备份目录（离线/测试环境） */
        private String localDir = "./data/backup";
        @Min(value = 100, message = "audit.lifecycle.backup.timeout-ms 必须 >= 100")
        @Max(value = 600000, message = "audit.lifecycle.backup.timeout-ms 不能超过 600000")
        private int timeoutMs = 30000;
        /** 上传后校验大小/摘要，防止静默损坏 */
        private boolean verifyChecksum = true;
    }

    @Data
    public static class Capacity {
        /** 使用率告警阈值 */
        @Min(value = 1, message = "audit.lifecycle.capacity.warn-percent 必须在 1~100 之间")
        @Max(value = 100, message = "audit.lifecycle.capacity.warn-percent 必须在 1~100 之间")
        private int warnPercent = 80;
        /** 使用率严重阈值，触发扩容提示/自动切换卷 */
        @Min(value = 1, message = "audit.lifecycle.capacity.critical-percent 必须在 1~100 之间")
        @Max(value = 100, message = "audit.lifecycle.capacity.critical-percent 必须在 1~100 之间")
        private int criticalPercent = 90;
        /** 达到严重阈值时自动切换到剩余空间更大的卷 */
        private boolean autoExpand = true;

        @AssertTrue(message = "audit.lifecycle.capacity.warn-percent 必须小于 critical-percent")
        public boolean isWarnBelowCritical() {
            return warnPercent < criticalPercent;
        }
    }
}
