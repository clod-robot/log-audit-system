package com.audit.service;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/**
 * 系统设置启动引导与周期性同步。
 *
 * <p>修复两类「前端设置了、后端引擎未更新」场景：</p>
 * <ol>
 *   <li>服务重启后引擎回退到 application.yml（DB 覆盖值从未在启动时下发）；</li>
 *   <li>运维直接修改 sys_config 或其它节点写库后，本节点引擎感知不到。</li>
 * </ol>
 *
 * <p>启动完成即全量下发一次；之后每 60 秒做一次差异同步（仅下发发生变化的键，
 * 空转时只有一次极小的 sys_config 查询，不会造成端口重绑抖动）。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class SettingsBootstrap {

    private final SettingsService settingsService;

    @EventListener(ApplicationReadyEvent.class)
    public void onReady() {
        try {
            int applied = settingsService.syncFromDb(true);
            log.info("启动配置下发完成: {} 项", applied);
        } catch (Exception e) {
            log.warn("启动配置下发失败（不影响服务启动）: {}", e.getMessage());
        }
    }

    @Scheduled(fixedDelay = 60_000L, initialDelay = 60_000L)
    public void periodicSync() {
        // FUN-03 角色矩阵：both（各进程均需同步运行期配置，DB 为单一事实源，幂等）
        try {
            settingsService.syncFromDb(false);
        } catch (Exception e) {
            log.debug("配置周期同步失败: {}", e.getMessage());
        }
    }
}
