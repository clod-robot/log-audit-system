package com.audit.soar;

import com.audit.mapper.SoarApprovalMapper;
import com.audit.mapper.SoarExecutionMapper;
import com.audit.mapper.SoarNodeRunMapper;
import com.audit.utils.RoleGuard;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.List;

/**
 * R4 SOAR 执行记录保留与清理。
 *
 * <p>只清理已终态（SUCCEEDED / FAILED / CANCELLED）且 update_time 早于保留期的执行，
 * 并级联逻辑删除其节点轨迹（soar_node_run）与审批记录（soar_approval）。
 * 活跃执行（RUNNING / WAITING / WAITING_APPROVAL）无论多久都不会被清理，统一由
 * {@link PlaybookEngine} 的超时与人工取消处理。</p>
 *
 * <p>分批执行，单批条数由 audit.soar.cleanup-batch-size 控制，单轮最多 200 批，
 * 避免一次清理锁表过久；多实例部署时仅 web 角色进程执行（RoleGuard.isWeb）。</p>
 */
@Slf4j
@Service
public class SoarRetentionService {

    /** 单轮清理最多批次数（每批 audit.soar.cleanup-batch-size 条） */
    static final int MAX_BATCHES_PER_ROUND = 200;

    private static final int MIN_BATCH_SIZE = 1;
    private static final int MAX_BATCH_SIZE = 2000;

    private final SoarExecutionMapper executionMapper;
    private final SoarNodeRunMapper nodeRunMapper;
    private final SoarApprovalMapper approvalMapper;
    private final SoarProperties props;

    public SoarRetentionService(SoarExecutionMapper executionMapper, SoarNodeRunMapper nodeRunMapper,
                                SoarApprovalMapper approvalMapper, SoarProperties props) {
        this.executionMapper = executionMapper;
        this.nodeRunMapper = nodeRunMapper;
        this.approvalMapper = approvalMapper;
        this.props = props;
    }

    /** 定时清理入口：仅 web 进程执行，retentionDays <= 0 表示关闭 */
    @Scheduled(fixedDelayString = "${audit.soar.cleanup-interval-ms:3600000}")
    public void scheduledCleanup() {
        if (!RoleGuard.isWeb()) return;
        if (props.getRetentionDays() <= 0) return;
        try {
            int cleaned = cleanup();
            if (cleaned > 0) {
                log.info("[SOAR] 过期执行记录清理完成：{} 条（保留 {} 天）", cleaned, props.getRetentionDays());
            }
        } catch (Exception e) {
            log.warn("[SOAR] 过期执行记录清理失败: {}", e.getMessage());
        }
    }

    /**
     * 分批清理超过保留期的终态执行（级联节点轨迹与审批记录）。
     *
     * @return 实际逻辑删除的执行条数
     */
    public int cleanup() {
        int retentionDays = props.getRetentionDays();
        if (retentionDays <= 0) return 0;
        LocalDateTime cutoff = LocalDateTime.now().minusDays(retentionDays);
        int batchSize = clampBatchSize(props.getCleanupBatchSize());
        int cleaned = 0;
        for (int i = 0; i < MAX_BATCHES_PER_ROUND; i++) {
            List<Long> ids = executionMapper.selectTerminalIdsBefore(cutoff, batchSize);
            if (ids == null || ids.isEmpty()) break;
            nodeRunMapper.logicalDeleteByExecutionIds(ids);
            approvalMapper.logicalDeleteByExecutionIds(ids);
            int n = executionMapper.logicalDeleteByIds(ids);
            cleaned += Math.max(0, n);
            if (ids.size() < batchSize) break;
        }
        return cleaned;
    }

    /** 保留天数（<=0 表示关闭自动清理） */
    public int retentionDays() {
        return props.getRetentionDays();
    }

    private static int clampBatchSize(int v) {
        if (v < MIN_BATCH_SIZE) return 500;
        return Math.min(v, MAX_BATCH_SIZE);
    }
}
