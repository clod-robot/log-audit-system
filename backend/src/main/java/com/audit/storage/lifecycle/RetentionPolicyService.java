package com.audit.storage.lifecycle;

import com.audit.entity.LogArchiveManifest;
import com.audit.mapper.LogArchiveManifestMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.LocalDate;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 【策略模式】留存策略服务
 *
 * <p>强制不短于 180 天（《网络安全法》六个月要求）；过期仅清理归档文件并保留清单状态，
 * 清单本身永久保留，形成可审计的销毁证据链。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class RetentionPolicyService {

    private final LogArchiveManifestMapper manifestMapper;
    private final LifecycleStorageProperties properties;

    /** 留存合规状态 */
    public Map<String, Object> status() {
        int effective = properties.effectiveRetentionDays();
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("configuredRetentionDays", properties.getRetentionDays());
        result.put("effectiveRetentionDays", effective);
        result.put("legalMinRetentionDays", LifecycleStorageProperties.LEGAL_MIN_RETENTION_DAYS);
        result.put("compliant", properties.getRetentionDays() >= LifecycleStorageProperties.LEGAL_MIN_RETENTION_DAYS);
        result.put("cutoffDate", LocalDate.now().minusDays(effective).toString());
        result.put("note", effective > properties.getRetentionDays()
                ? "配置低于法定 6 个月，已自动抬升至 180 天"
                : "满足《网络安全法》日志留存不少于 6 个月要求");

        List<LogArchiveManifest> archives = manifestMapper.selectActiveOrderByPartitionDate();
        result.put("archiveCount", archives.size());
        if (!archives.isEmpty()) {
            result.put("oldestArchiveDate", archives.get(0).getPartitionDate());
            result.put("newestArchiveDate", archives.get(archives.size() - 1).getPartitionDate());
        }
        return result;
    }

    /** 清理超过留存期的归档文件（清单保留并标记 PURGED） */
    public synchronized Map<String, Object> purgeExpired() {
        LocalDate cutoff = LocalDate.now().minusDays(properties.effectiveRetentionDays());
        List<LogArchiveManifest> expired = manifestMapper.selectExpiredBefore(cutoff);
        int purged = 0;
        int missing = 0;
        int skippedUnbackedUp = 0;
        long freedBytes = 0;
        for (LogArchiveManifest manifest : expired) {
            // 合规修复 P0-3：只有备份成功（DONE）的归档才允许销毁。
            // 未备份/备份失败时删除会造成不可恢复的数据丢失，此处跳过并告警，清单状态不变。
            if (!"DONE".equals(manifest.getBackupStatus())) {
                skippedUnbackedUp++;
                log.warn("归档 {} 备份状态为 {}，为满足不可抵赖留存要求暂不清理，请先完成备份",
                        manifest.getArchiveId(), manifest.getBackupStatus());
                continue;
            }
            long size = manifest.getCompressedBytes() == null ? 0 : manifest.getCompressedBytes();
            try {
                // 仅允许删除归档存储卷内的文件，防止篡改清单路径触发任意文件删除
                Path file = properties.requireStorageFile(manifest.getFilePath());
                if (Files.deleteIfExists(file)) {
                    freedBytes += size;
                } else {
                    missing++;
                }
            } catch (Exception e) {
                log.warn("删除过期归档失败 {}: {}", manifest.getFilePath(), e.getMessage());
                continue;
            }
            manifest.setStatus("PURGED");
            manifestMapper.updateById(manifest);
            purged++;
        }
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("cutoffDate", cutoff.toString());
        result.put("candidates", expired.size());
        result.put("purged", purged);
        result.put("missingFiles", missing);
        result.put("skippedUnbackedUp", skippedUnbackedUp);
        result.put("freedBytes", freedBytes);
        log.info("留存清理完成：阈值 {}，清理 {} 个归档，跳过未备份 {} 个，释放 {} 字节",
                cutoff, purged, skippedUnbackedUp, freedBytes);
        return result;
    }
}
