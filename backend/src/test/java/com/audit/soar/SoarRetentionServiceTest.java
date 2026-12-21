package com.audit.soar;

import com.audit.entity.*;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;

import static org.junit.jupiter.api.Assertions.*;

/** R4 SOAR 执行记录保留与清理：只删过期终态、级联轨迹/审批、保留期<=0 关闭、分批循环 */
class SoarRetentionServiceTest {

    private InMemorySoarStore store;
    private SoarProperties props;
    private SoarRetentionService retention;

    @BeforeEach
    void setUp() {
        store = new InMemorySoarStore();
        props = new SoarProperties();
        props.setRetentionDays(180);
        retention = new SoarRetentionService(store.executionMapper(), store.nodeRunMapper(),
                store.approvalMapper(), props);
    }

    // ==================== 夹具 ====================

    private SoarExecution exec(long id, String status, LocalDateTime updateTime) {
        SoarExecution e = new SoarExecution();
        e.setId(id);
        e.setPlaybookId(1L);
        e.setPlaybookCode("pb-1");
        e.setPlaybookName("测试剧本");
        e.setStatus(status);
        e.setTriggerType(PlaybookEngine.TRIGGER_MANUAL);
        e.setDryRun(0);
        e.setDepth(0);
        e.setCreateTime(updateTime);
        e.setUpdateTime(updateTime);
        e.setDeleted(0L);
        store.executions.put(id, e);
        return e;
    }

    private void nodeRun(long id, long executionId, String nodeKey, String status) {
        SoarNodeRun r = new SoarNodeRun();
        r.setId(id);
        r.setExecutionId(executionId);
        r.setNodeKey(nodeKey);
        r.setNodeType("ACTION");
        r.setNodeName(nodeKey);
        r.setStatus(status);
        r.setAttempt(1);
        r.setCreateTime(LocalDateTime.now());
        r.setUpdateTime(LocalDateTime.now());
        r.setDeleted(0L);
        store.nodeRuns.put(id, r);
    }

    private void approval(long id, long executionId, String status) {
        SoarApproval a = new SoarApproval();
        a.setId(id);
        a.setExecutionId(executionId);
        a.setNodeKey("approve-1");
        a.setPlaybookCode("pb-1");
        a.setActionName("封禁 IP");
        a.setStatus(status);
        a.setCreateTime(LocalDateTime.now());
        a.setUpdateTime(LocalDateTime.now());
        a.setDeleted(0L);
        store.approvals.put(id, a);
    }

    // ==================== 用例 ====================

    @Test
    void cleansOnlyExpiredTerminalExecutions() {
        LocalDateTime old = LocalDateTime.now().minusDays(200);
        LocalDateTime recent = LocalDateTime.now().minusDays(10);
        exec(1L, SoarExecution.STATUS_SUCCEEDED, old);
        exec(2L, SoarExecution.STATUS_FAILED, old);
        exec(3L, SoarExecution.STATUS_CANCELLED, old);
        exec(4L, SoarExecution.STATUS_SUCCEEDED, recent);          // 未到期终态
        exec(5L, SoarExecution.STATUS_RUNNING, old);               // 活跃：永不清理
        exec(6L, SoarExecution.STATUS_WAITING, old);               // 活跃：永不清理
        exec(7L, SoarExecution.STATUS_WAITING_APPROVAL, old);      // 活跃：永不清理

        int cleaned = retention.cleanup();

        assertEquals(3, cleaned);
        for (long id : new long[]{1L, 2L, 3L}) {
            assertEquals(id, store.executions.get(id).getDeleted(), "过期终态执行应被逻辑删除(deleted=id)");
        }
        for (long id : new long[]{4L, 5L, 6L, 7L}) {
            assertEquals(0L, store.executions.get(id).getDeleted(), "未到期或活跃执行不得被清理: " + id);
        }
        // 已删执行不能再被选中
        assertEquals(0, retention.cleanup(), "重复清理应幂等");
    }

    @Test
    void cascadeDeletesNodeRunsAndApprovals() {
        LocalDateTime old = LocalDateTime.now().minusDays(300);
        exec(11L, SoarExecution.STATUS_SUCCEEDED, old);
        exec(12L, SoarExecution.STATUS_FAILED, LocalDateTime.now().minusDays(5));
        nodeRun(101L, 11L, "cond-1", SoarNodeRun.STATUS_SUCCEEDED);
        nodeRun(102L, 11L, "block-1", SoarNodeRun.STATUS_SUCCEEDED);
        nodeRun(103L, 12L, "cond-1", SoarNodeRun.STATUS_SUCCEEDED);
        approval(201L, 11L, SoarApproval.STATUS_APPROVED);
        approval(202L, 12L, SoarApproval.STATUS_PENDING);

        int cleaned = retention.cleanup();

        assertEquals(1, cleaned);
        assertEquals(101L, store.nodeRuns.get(101L).getDeleted());
        assertEquals(102L, store.nodeRuns.get(102L).getDeleted());
        assertEquals(201L, store.approvals.get(201L).getDeleted());
        assertEquals(0L, store.nodeRuns.get(103L).getDeleted(), "未过期执行的轨迹不受影响");
        assertEquals(0L, store.approvals.get(202L).getDeleted(), "未过期执行的审批不受影响");
        assertEquals(0L, store.executions.get(12L).getDeleted());
    }

    @Test
    void retentionDaysNotPositiveDisablesCleanup() {
        exec(21L, SoarExecution.STATUS_SUCCEEDED, LocalDateTime.now().minusDays(3650));
        props.setRetentionDays(0);
        assertEquals(0, retention.cleanup());
        assertEquals(0L, store.executions.get(21L).getDeleted());
        retention.scheduledCleanup();
        assertEquals(0L, store.executions.get(21L).getDeleted());

        props.setRetentionDays(-3);
        assertEquals(0, retention.cleanup());
        assertEquals(0L, store.executions.get(21L).getDeleted());
    }

    @Test
    void batchCleaningLoopsUntilAllExpiredAreRemoved() {
        LocalDateTime old = LocalDateTime.now().minusDays(200);
        for (long id = 31L; id <= 35L; id++) {
            exec(id, SoarExecution.STATUS_SUCCEEDED, old.minusMinutes(id));
            nodeRun(300L + id, id, "n1", SoarNodeRun.STATUS_SUCCEEDED);
        }
        props.setCleanupBatchSize(2);

        int cleaned = retention.cleanup();

        assertEquals(5, cleaned);
        for (long id = 31L; id <= 35L; id++) {
            assertEquals(id, store.executions.get(id).getDeleted());
            assertEquals(300L + id, store.nodeRuns.get(300L + id).getDeleted());
        }
    }

    @Test
    void cutoffBoundaryExactlyRetentionDaysIsKept() {
        // 刚超过保留期 1 分钟：删除；差 1 分钟到保留期：保留
        exec(41L, SoarExecution.STATUS_FAILED, LocalDateTime.now().minusDays(180).minusMinutes(1));
        exec(42L, SoarExecution.STATUS_FAILED, LocalDateTime.now().minusDays(180).plusMinutes(1));

        int cleaned = retention.cleanup();

        assertEquals(1, cleaned);
        assertEquals(41L, store.executions.get(41L).getDeleted());
        assertEquals(0L, store.executions.get(42L).getDeleted());
    }

    @Test
    void cleanupBatchSizeIsClampedIntoRange() {
        LocalDateTime old = LocalDateTime.now().minusDays(365);
        for (long id = 51L; id <= 54L; id++) {
            exec(id, SoarExecution.STATUS_CANCELLED, old);
        }
        props.setCleanupBatchSize(0); // 非法值回落默认 500，仍应一次取完
        assertEquals(4, retention.cleanup());
        for (long id = 51L; id <= 54L; id++) {
            assertEquals(id, store.executions.get(id).getDeleted());
        }
    }

    @Test
    void scheduledCleanupRunsWhenEnabledAndLogsNothingWhenEmpty() {
        exec(61L, SoarExecution.STATUS_SUCCEEDED, LocalDateTime.now().minusDays(400));
        retention.scheduledCleanup(); // RoleGuard 默认 web；retentionDays=180
        assertEquals(61L, store.executions.get(61L).getDeleted());
        // 无过期数据时再次执行不抛异常
        assertDoesNotThrow(() -> retention.scheduledCleanup());
    }

    @Test
    void retentionDaysAccessorReflectsConfig() {
        assertEquals(180, retention.retentionDays());
        props.setRetentionDays(30);
        assertEquals(30, retention.retentionDays());
    }
}
