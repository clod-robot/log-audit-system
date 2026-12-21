package com.audit.search;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.LocalDate;
import java.time.temporal.IsoFields;
import java.util.List;

/**
 * 版本B（elasticsearch）按周索引滚动与过期清理服务。
 *
 * <p>职责：</p>
 * <ul>
 *   <li><b>滚动</b>：每天检查当前 ISO 周；进入新周时由 {@link EsIndexManager#rolloverIfNeeded()}
 *       创建新周索引、读别名加入新索引、写别名原子切到新索引。旧周索引仍可被检索，写入只落新索引。</li>
 *   <li><b>清理</b>：ILM（见 {@link EsIndexManager#ensureIlmPolicy()}）是主清理手段，按 retentionDays 自动删除；
 *       当 ILM 关闭时，本服务按索引命名中的周键兜底删除超过保留期的索引（仅删除本系统管理的 {alias}-* 索引）。</li>
 * </ul>
 *
 * <p>仅 web 主进程执行定时任务，避免 collector 进程重复滚动；操作全部幂等，重复执行安全。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
@ConditionalOnProperty(name = "audit.search.engine", havingValue = "elasticsearch")
public class EsRolloverService {

    private final EsIndexManager indexManager;
    private final SearchProperties props;

    /** 每天凌晨检查一次是否需要滚动到新周索引（跨周后首次运行即创建） */
    @Scheduled(cron = "${audit.search.es-rollover-cron:0 5 1 * * ?}")
    public void rollover() {
        if (!com.audit.utils.RoleGuard.isWeb()) {
            return;
        }
        try {
            indexManager.rolloverIfNeeded();
        } catch (Exception e) {
            log.warn("[ES滚动] 按周滚动检查异常: {}", e.getMessage());
        }
        // R1 字段治理：每日检查 mapping 字段使用率，≥80% 记录告警日志（防字段爆炸）
        try {
            java.util.Map<String, Object> fs = indexManager.fieldStats();
            if (Boolean.TRUE.equals(fs.get("fieldWarning"))) {
                log.warn("[ES治理] mapping 字段数 {} / 上限 {}（{}%），接近字段上限，请检查是否有异常动态字段",
                        fs.get("fieldCount"), fs.get("fieldLimit"), fs.get("fieldUsagePct"));
            }
        } catch (Exception e) {
            log.debug("[ES治理] 字段数检查异常: {}", e.getMessage());
        }
    }

    /** 每日兜底清理过期周索引（ILM 开启时由 ES 负责，此处跳过） */
    @Scheduled(cron = "${audit.search.es-cleanup-cron:0 35 1 * * ?}")
    public void cleanupExpired() {
        if (!com.audit.utils.RoleGuard.isWeb()) {
            return;
        }
        if (props.isEsIlmEnabled()) {
            return; // ILM delete 阶段是主清理手段
        }
        String alias = props.getEsIndex();
        String writeAlias = props.getEsWriteAlias();
        String activeWrite = indexManager.currentAliasTarget(writeAlias);
        int retentionDays = Math.max(180, props.getEsRetentionDays());
        LocalDate cutoff = LocalDate.now().minusDays(retentionDays);
        String cutoffWeek = String.format("%04dW%02d", cutoff.get(IsoFields.WEEK_BASED_YEAR),
                cutoff.get(IsoFields.WEEK_OF_WEEK_BASED_YEAR));
        List<String> indices = indexManager.listIndices(alias);
        for (String index : indices) {
            if (index.equals(activeWrite)) {
                continue; // 当前写索引永不删除
            }
            String wk = weekKeyFromIndex(index);
            if (wk != null && wk.compareTo(cutoffWeek) < 0) {
                indexManager.deleteIndex(index); // 会从读别名自动移除
                log.info("[ES清理] ILM 关闭，兜底删除过期周索引 {}（周键 {} < 阈值 {}）", index, wk, cutoffWeek);
            }
        }
    }

    /** 从索引名解析周键（形如 {alias}-{analyzer}-2026W52-HHMMSS）；解析不出返回 null */
    static String weekKeyFromIndex(String index) {
        if (index == null) {
            return null;
        }
        java.util.regex.Matcher m = java.util.regex.Pattern
                .compile("(\\d{4}W\\d{2})(-\\d{6})?$").matcher(index);
        return m.find() ? m.group(1) : null;
    }
}
