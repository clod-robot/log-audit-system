package com.audit.storage.lifecycle;

import jakarta.annotation.PreDestroy;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.LocalDate;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * 【调度】存储生命周期定时任务
 *
 * <p>归档/压缩是长耗时 I/O，提交到独立单线程守护线程执行，避免占用 Spring 调度线程影响告警等其他任务；
 * 通过 AtomicBoolean 防止上一轮未结束时重复触发。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class StorageLifecycleScheduler {

    private final StorageLifecycleService lifecycleService;
    private final LifecycleStorageProperties properties;
    private final AtomicBoolean running = new AtomicBoolean(false);
    private final ExecutorService executor = Executors.newSingleThreadExecutor(r -> {
        Thread thread = new Thread(r, "storage-lifecycle");
        thread.setDaemon(true);
        return thread;
    });

    @Scheduled(cron = "${audit.lifecycle.archive-cron:0 30 2 * * ?}")
    public void daily() {
        if (!com.audit.utils.RoleGuard.isWeb()) return; // 定时任务仅 web 主进程执行
        if (!properties.isArchiveEnabled()) {
            return;
        }
        if (!running.compareAndSet(false, true)) {
            log.warn("上一轮存储生命周期任务仍在执行，本次跳过");
            return;
        }
        executor.submit(() -> {
            try {
                int days = Math.max(1, properties.getMaxArchiveDaysPerRun());
                for (int i = days; i >= 1; i--) {
                    lifecycleService.archiveDate(LocalDate.now().minusDays(i));
                }
                lifecycleService.verifyAll();
                lifecycleService.backupAll();
                lifecycleService.purgeExpired();
                log.info("存储生命周期任务完成");
            } catch (Exception e) {
                log.error("存储生命周期任务失败", e);
            } finally {
                running.set(false);
            }
        });
    }

    @PreDestroy
    public void shutdown() {
        executor.shutdown();
    }
}
