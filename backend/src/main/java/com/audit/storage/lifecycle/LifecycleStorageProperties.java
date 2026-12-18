package com.audit.storage.lifecycle;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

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
@Data
@Component
@ConfigurationProperties(prefix = "audit.lifecycle")
public class LifecycleStorageProperties {

    /** 法定最短留存天数：6 个月 */
    public static final int LEGAL_MIN_RETENTION_DAYS = 180;

    /** 是否开启定时归档 */
    private boolean archiveEnabled = true;

    /** 主归档目录（未配置 volumes 时使用） */
    private String archiveDir = "./data/archive";

    /** 可扩容的存储卷列表（多盘/分布式挂载点），写入时自动选择剩余空间最大者 */
    private List<String> volumes = new ArrayList<>();

    /** 配置的留存天数（最终生效值不低于 180） */
    private int retentionDays = 180;

    /** GZIP 压缩级别 1~9 */
    private int gzipLevel = 6;

    /** 单批读取日志条数 */
    private int batchSize = 5000;

    /** 并行压缩/序列化分片数 */
    private int parallelChunks = 4;

    /** 单次调度最多补归档的天数，避免一次性回补拖垮磁盘 */
    private int maxArchiveDaysPerRun = 7;

    /** 归档调度 Cron */
    private String archiveCron = "0 30 2 * * ?";

    private Backup backup = new Backup();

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

    @Data
    public static class Backup {
        private boolean enabled = false;
        /** ftp / nfs / local */
        private String type = "local";
        private String host = "";
        private int port = 21;
        private String username = "";
        private String password = "";
        private String remoteDir = "/audit-backup";
        /** NFS 挂载点（Linux 上挂载后的本地目录） */
        private String nfsPath = "";
        /** 本地备份目录（离线/测试环境） */
        private String localDir = "./data/backup";
        private int timeoutMs = 30000;
        /** 上传后校验大小/摘要，防止静默损坏 */
        private boolean verifyChecksum = true;
    }

    @Data
    public static class Capacity {
        /** 使用率告警阈值 */
        private int warnPercent = 80;
        /** 使用率严重阈值，触发扩容提示/自动切换卷 */
        private int criticalPercent = 90;
        /** 达到严重阈值时自动切换到剩余空间更大的卷 */
        private boolean autoExpand = true;
    }
}
