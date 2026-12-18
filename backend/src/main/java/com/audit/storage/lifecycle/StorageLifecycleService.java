package com.audit.storage.lifecycle;

import com.audit.common.PageResult;
import com.audit.entity.LogArchiveManifest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.time.LocalDate;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 【门面模式】全生命周期存储编排
 *
 * <p>对外统一暴露状态、归档、校验、备份、留存清理与扩容能力，
 * 调度器与控制器只依赖该门面，避免跨服务耦合。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class StorageLifecycleService {

    private final ArchiveService archiveService;
    private final RetentionPolicyService retentionService;
    private final CapacityService capacityService;
    private final BackupService backupService;
    private final LifecycleStorageProperties properties;

    /** 全生命周期总览 */
    public Map<String, Object> status() {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("archiveEnabled", properties.isArchiveEnabled());
        result.put("archiveDir", properties.getArchiveDir());
        result.put("compression", "gzip-" + properties.getGzipLevel());
        result.put("batchSize", properties.getBatchSize());
        result.put("parallelChunks", properties.getParallelChunks());
        result.put("retention", retentionService.status());
        result.put("capacity", capacityService.status());
        result.put("backup", backupService.status());
        result.put("archiveStats", archiveService.stats());
        return result;
    }

    public Map<String, Object> archiveDate(LocalDate day) {
        return archiveService.archive(day);
    }

    public Map<String, Object> verifyAll() {
        return archiveService.verifyAll();
    }

    public Map<String, Object> backupAll() {
        return backupService.backupAll();
    }

    public Map<String, Object> purgeExpired() {
        return retentionService.purgeExpired();
    }

    /** 每日例程：归档 → 校验 → 备份 → 清理 */
    public Map<String, Object> runDaily(LocalDate day) {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("archive", archiveService.archive(day));
        result.put("verify", archiveService.verifyAll());
        result.put("backup", backupService.backupAll());
        result.put("retention", retentionService.purgeExpired());
        return result;
    }

    public PageResult<LogArchiveManifest> archives(int page, int size, String status) {
        return archiveService.page(page, size, status);
    }

    public LogArchiveManifest manifest(String archiveId) {
        return archiveService.findByArchiveId(archiveId);
    }

    public Map<String, Object> verify(String archiveId) {
        return archiveService.verify(archiveId);
    }

    public Map<String, Object> backup(String archiveId) {
        return backupService.backupOne(archiveId);
    }

    public List<Map<String, Object>> restore(String archiveId, int limit) throws java.io.IOException {
        return archiveService.restore(archiveId, limit);
    }

    public Map<String, Object> capacity() {
        return capacityService.status();
    }

    public Map<String, Object> addVolume(String path) {
        return capacityService.addVolume(path);
    }
}
