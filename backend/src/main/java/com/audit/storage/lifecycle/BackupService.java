package com.audit.storage.lifecycle;

import com.audit.concurrent.ThreadPoolManager;
import com.audit.entity.LogArchiveManifest;
import com.audit.mapper.LogArchiveManifestMapper;
import com.audit.storage.lifecycle.backup.BackupTarget;
import com.audit.storage.lifecycle.backup.BackupTargetFactory;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorCompletionService;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.Semaphore;
import java.util.concurrent.locks.ReentrantLock;

/**
 * 【增量 + 校验】归档备份服务
 *
 * <p>只备份尚未成功的归档；上传前重新计算 SHA-256 与清单比对，发现本地损坏则拒绝备份；
 * 上传后由目标端回读校验，成功才标记 DONE，失败标记 FAILED 供下一次重试。</p>
 *
 * <p>并发设计：备份是纯 I/O 等待（FTP/NFS/磁盘拷贝），逐个串行会让上百个归档的备份窗口拉长到小时级。
 * 这里用"有界并发 + 完成即汇总"：并发度取 {@code audit.lifecycle.parallel-chunks}，
 * 每个任务独占一个 {@link BackupTarget} 实例（FTP 连接、上传句柄都不跨线程共享），
 * 由虚拟线程池承载，主线程用 {@link ExecutorCompletionService} 收结果，任一任务失败不影响其余归档。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class BackupService {

    private final LogArchiveManifestMapper manifestMapper;
    private final LifecycleStorageProperties properties;
    private final BackupTargetFactory targetFactory;
    private final ThreadPoolManager threadPoolManager;
    private final ReentrantLock backupLock = new ReentrantLock();

    /** 全量增量备份（有界并发） */
    public Map<String, Object> backupAll() {
        if (!properties.getBackup().isEnabled()) {
            return disabled();
        }
        if (!backupLock.tryLock()) {
            return result("BUSY", 0, 0, 0, "已有备份任务执行中");
        }
        try {
            // 仅用于描述；实际上传时每个任务各自 create()，避免共享可变状态（FTP 连接等）
            BackupTarget target = targetFactory.create();
            List<LogArchiveManifest> candidates = manifestMapper.selectBackupCandidates();
            int[] counters = backupConcurrently(candidates);
            Map<String, Object> result = result("COMPLETED", counters[0], counters[1], counters[2],
                    "备份目标 " + target.description());
            result.put("target", target.description());
            result.put("parallel", Math.max(1, Math.min(properties.getParallelChunks(), candidates.size())));
            return result;
        } finally {
            backupLock.unlock();
        }
    }

    /**
     * 有界并发备份，返回 [成功, 跳过, 失败]。
     *
     * <p>先用信号量限制在途任务数，再提交到虚拟线程池；信号量由任务在 finally 中释放，
     * 因此既不会一次性创建 N 个上传，也不会因为等待结果而阻塞提交。</p>
     */
    private int[] backupConcurrently(List<LogArchiveManifest> candidates) {
        int[] counters = new int[3];
        if (candidates == null || candidates.isEmpty()) {
            return counters;
        }
        int parallelism = Math.max(1, Math.min(properties.getParallelChunks(), candidates.size()));
        Semaphore permits = new Semaphore(parallelism);
        ExecutorCompletionService<String> completion =
                new ExecutorCompletionService<>(threadPoolManager.getWritePool());
        int submitted = 0;
        for (LogArchiveManifest manifest : candidates) {
            permits.acquireUninterruptibly();
            try {
                completion.submit(() -> {
                    try {
                        return backupInternal(manifest, targetFactory.create());
                    } finally {
                        permits.release();
                    }
                });
                submitted++;
            } catch (RejectedExecutionException e) {
                permits.release();
                counters[2]++;
                log.warn("备份任务提交被拒绝: {}", manifest.getArchiveId());
            }
        }
        for (int i = 0; i < submitted; i++) {
            try {
                String outcome = completion.take().get();
                switch (outcome) {
                    case "DONE" -> counters[0]++;
                    case "SKIPPED" -> counters[1]++;
                    default -> counters[2]++;
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                counters[2] += submitted - i;
                break;
            } catch (ExecutionException e) {
                counters[2]++;
                Throwable cause = e.getCause() == null ? e : e.getCause();
                log.warn("备份任务异常: {}", cause.getMessage());
            }
        }
        return counters;
    }

    /** 单归档备份 */
    public Map<String, Object> backupOne(String archiveId) {
        if (!properties.getBackup().isEnabled()) {
            return disabled();
        }
        LogArchiveManifest manifest = manifestMapper.selectByArchiveId(archiveId);
        if (manifest == null) {
            return result("NOT_FOUND", 0, 0, 1, "归档不存在: " + archiveId);
        }
        if (!backupLock.tryLock()) {
            return result("BUSY", 0, 0, 0, "已有备份任务执行中");
        }
        try {
            String outcome = backupInternal(manifest, targetFactory.create());
            Map<String, Object> result = result(outcome, "DONE".equals(outcome) ? 1 : 0,
                    "SKIPPED".equals(outcome) ? 1 : 0, "FAILED".equals(outcome) ? 1 : 0, archiveId);
            result.put("archiveId", archiveId);
            return result;
        } finally {
            backupLock.unlock();
        }
    }

    /** 备份状态概览 */
    public Map<String, Object> status() {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("enabled", properties.getBackup().isEnabled());
        result.put("type", properties.getBackup().getType());
        if (properties.getBackup().isEnabled()) {
            result.put("target", targetFactory.create().description());
        }
        long pending = manifestMapper.countBackupPending();
        long done = manifestMapper.countBackupDone();
        result.put("pending", pending);
        result.put("backedUp", done);
        result.put("lastBackupTime", manifestMapper.selectLatestBackupTime());
        return result;
    }

    private String backupInternal(LogArchiveManifest manifest, BackupTarget target) {
        if ("PURGED".equals(manifest.getStatus())) {
            return "SKIPPED";
        }
        if ("DONE".equals(manifest.getBackupStatus())) {
            return "SKIPPED";
        }
        Path file;
        try {
            file = properties.requireStorageFile(manifest.getFilePath());
        } catch (IllegalArgumentException e) {
            markFailed(manifest, target, "归档路径非法: " + e.getMessage());
            return "FAILED";
        }
        if (!Files.isRegularFile(file)) {
            markFailed(manifest, target, "归档文件不存在");
            return "FAILED";
        }
        try {
            String checksum = HashChain.sha256(file);
            if (manifest.getChecksum() != null && !checksum.equalsIgnoreCase(manifest.getChecksum())) {
                markFailed(manifest, target, "归档校验和不一致，拒绝备份（疑似损坏或被篡改）");
                return "FAILED";
            }
            long size = Files.size(file);
            boolean ok = target.upload(file, manifest.getArchiveId() + ".log.gz", size, checksum);
            if (!ok) {
                markFailed(manifest, target, "备份目标返回失败");
                return "FAILED";
            }
            manifest.setBackupStatus("DONE");
            manifest.setBackupTarget(target.description());
            manifest.setBackupTime(LocalDateTime.now());
            manifestMapper.updateById(manifest);
            return "DONE";
        } catch (Exception e) {
            log.warn("备份 {} 失败: {}", manifest.getArchiveId(), e.getMessage());
            markFailed(manifest, target, e.getMessage());
            return "FAILED";
        }
    }

    private void markFailed(LogArchiveManifest manifest, BackupTarget target, String reason) {
        manifest.setBackupStatus("FAILED");
        manifest.setBackupTarget(target.description() + " | " + reason);
        manifestMapper.updateById(manifest);
    }

    private Map<String, Object> disabled() {
        Map<String, Object> result = result("DISABLED", 0, 0, 0, "备份未启用");
        result.put("enabled", false);
        return result;
    }

    private static Map<String, Object> result(String status, int done, int skipped, int failed,
                                              String message) {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("status", status);
        result.put("success", done);
        result.put("skipped", skipped);
        result.put("failed", failed);
        result.put("message", message);
        return result;
    }
}
