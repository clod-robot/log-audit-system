package com.audit.soar;

import com.audit.mapper.SoarApprovalMapper;
import com.audit.mapper.SoarExecutionMapper;
import com.audit.mapper.SoarNodeRunMapper;
import com.audit.utils.RoleGuard;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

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
    /** B4：定时入口为同类自调用，@Transactional 代理不生效；单批改用 TransactionTemplate 保证原子 */
    @Autowired(required = false)
    private TransactionTemplate txTemplate;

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
    @Transactional(rollbackFor = Exception.class)
    public int cleanup() {
        int retentionDays = props.getRetentionDays();
        if (retentionDays <= 0) return 0;
        LocalDateTime cutoff = LocalDateTime.now().minusDays(retentionDays);
        int batchSize = clampBatchSize(props.getCleanupBatchSize());
        int cleaned = 0;
        for (int i = 0; i < MAX_BATCHES_PER_ROUND; i++) {
            List<Long> ids = executionMapper.selectTerminalIdsBefore(cutoff, batchSize);
            if (ids == null || ids.isEmpty()) break;
            int[] deleted = {0};
            runInTx(() -> {
                // B4：先逻辑删 execution 再级联子表，同一事务提交/回滚；中途异常不会留下孤儿轨迹/审批
                deleted[0] = executionMapper.logicalDeleteByIds(ids);
                nodeRunMapper.logicalDeleteByExecutionIds(ids);
                approvalMapper.logicalDeleteByExecutionIds(ids);
            });
            cleaned += Math.max(0, deleted[0]);
            if (ids.size() < batchSize) break;
        }
        return cleaned;
    }

    /** 单批清理在事务内执行；无事务模板（单测手工构造）时直接执行 */
    private void runInTx(Runnable work) {
        TransactionTemplate tt = txTemplate;
        if (tt == null) {
            work.run();
            return;
        }
        tt.executeWithoutResult(status -> work.run());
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
