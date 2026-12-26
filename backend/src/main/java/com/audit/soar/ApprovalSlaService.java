package com.audit.soar;

import com.audit.entity.NotificationMessage;
import com.audit.entity.SoarApproval;
import com.audit.entity.SoarApprovalSla;
import com.audit.mapper.NotificationMessageMapper;
import com.audit.mapper.SoarApprovalMapper;
import com.audit.mapper.SoarApprovalSlaMapper;
import com.audit.mybatis.IdGen;
import com.audit.utils.RoleGuard;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.function.BooleanSupplier;

/**
 * G8 审批 SLA：到期前提醒 + 超时升级（自动延长截止时间并把升级通知发到指定审批人）。
 *
 * <p>BUG-02 并发安全：
 * <ul>
 *   <li>提醒/升级资格通过 {@code UPDATE ... WHERE reminded_at IS NULL / escalated_at IS NULL}
 *       原子抢占，只有影响行数=1 的实例才发送通知，杜绝多实例重复通知；</li>
 *   <li>超时升级对 {@code soar_approval.expire_time} 做 CAS（期望值=扫描时的旧值），
 *       且与 SLA 抢占、通知落库在同一事务内，任一步失败整体回滚；</li>
 *   <li>升级通知对象使用 SLA 行上固化的 {@code escalated_to} 快照，而非重新读取当前配置。</li>
 * </ul>
 */
@Slf4j
@Service
public class ApprovalSlaService {

    private static final int BATCH = 200;

    private final SoarProperties props;
    private final SoarApprovalMapper approvalMapper;
    private final SoarApprovalSlaMapper slaMapper;
    private final NotificationMessageMapper messageMapper;
    private final TransactionTemplate txTemplate;

    public ApprovalSlaService(SoarProperties props,
                              SoarApprovalMapper approvalMapper,
                              SoarApprovalSlaMapper slaMapper,
                              NotificationMessageMapper messageMapper,
                              ObjectProvider<TransactionTemplate> txTemplateProvider) {
        this.props = props;
        this.approvalMapper = approvalMapper;
        this.slaMapper = slaMapper;
        this.messageMapper = messageMapper;
        this.txTemplate = txTemplateProvider == null ? null : txTemplateProvider.getIfAvailable();
    }

    @Scheduled(fixedDelayString = "${audit.soar.approval-sla-poll-ms:60000}", initialDelay = 30_000)
    public void scan() {
        if (!props.isApprovalSlaEnabled() || !RoleGuard.isWeb()) return;
        LocalDateTime now = LocalDateTime.now();
        List<SoarApproval> pending;
        try {
            pending = approvalMapper.selectPendingWithDeadline(BATCH);
        } catch (Exception e) {
            log.error("[审批SLA] 扫描待审批记录失败: {}", e.getMessage(), e);
            return;
        }
        if (pending == null) return;
        for (SoarApproval ap : pending) {
            try {
                handle(ap, now);
            } catch (Exception e) {
                log.warn("[审批SLA] 处理审批 {} 失败: {}", ap.getId(), e.getMessage());
            }
        }
    }

    private void handle(SoarApproval ap, LocalDateTime now) {
        if (ap.getExpireTime() == null) return;
        SoarApprovalSla sla = slaMapper.selectByApprovalId(ap.getId());
        int remindMinutes = Math.max(0, props.getApprovalSlaReminderMinutes());
        int escalationMinutes = Math.max(0, props.getApprovalSlaEscalationMinutes());

        if (remindMinutes > 0 && ap.getExpireTime().isAfter(now)
                && Duration.between(now, ap.getExpireTime()).toMinutes() <= remindMinutes
                && (sla == null || sla.getRemindedAt() == null)) {
            ensureSla(sla, ap.getId(), now);
            String recipients = recipients();
            boolean ok = inTx(() -> {
                if (slaMapper.markReminded(ap.getId(), now) != 1) {
                    return false;
                }
                notify(ap, "审批即将超时", "审批单 " + ap.getId() + "（" + ap.getActionName()
                        + "）将在 " + remindMinutes + " 分钟内超时，请尽快处理。", recipients);
                return true;
            });
            if (ok) {
                log.info("[审批SLA] 审批 {} 已发送超时提醒", ap.getId());
            }
        }

        if (escalationMinutes > 0 && !ap.getExpireTime().isAfter(now)
                && (sla == null || sla.getEscalatedAt() == null)) {
            ensureSla(sla, ap.getId(), now);
            String recipients = recipients();
            String remark = "；审批超时，已自动升级并延长 " + escalationMinutes + " 分钟";
            boolean ok = inTx(() -> {
                // CAS：仅当截止时间仍为扫描时的旧值才延长，避免与人工处理/其他实例竞争
                int affected = approvalMapper.extendExpire(ap.getId(),
                        now.plusMinutes(escalationMinutes), remark, ap.getExpireTime());
                if (affected != 1) {
                    return false; // 已被人工处理或已被其他实例延长
                }
                if (slaMapper.markEscalated(ap.getId(), now, recipients) != 1) {
                    // 已被其他实例抢占升级资格：抛出以回滚上面的截止时间延长
                    throw new IllegalStateException("升级资格已被抢占");
                }
                notify(ap, "审批超时已升级", "审批单 " + ap.getId() + "（" + ap.getActionName()
                        + "）已超时，现已转交 " + (recipients.isBlank() ? "审批人" : recipients)
                        + " 并延长 " + escalationMinutes + " 分钟。", recipients);
                return true;
            });
            if (ok) {
                log.info("[审批SLA] 审批 {} 已超时升级", ap.getId());
            }
        }
    }

    private boolean inTx(BooleanSupplier work) {
        try {
            if (txTemplate == null) {
                return work.getAsBoolean();
            }
            Boolean r = txTemplate.execute(status -> work.getAsBoolean());
            return Boolean.TRUE.equals(r);
        } catch (Exception e) {
            log.warn("[审批SLA] 事务处理失败: {}", e.getMessage());
            return false;
        }
    }

    private SoarApprovalSla ensureSla(SoarApprovalSla existing, long approvalId, LocalDateTime now) {
        if (existing != null) return existing;
        SoarApprovalSla row = new SoarApprovalSla();
        row.setId(IdGen.nextId());
        row.setApprovalId(approvalId);
        row.setStatus("PENDING");
        row.setCreateTime(now);
        row.setUpdateTime(now);
        row.setDeleted(0);
        try {
            slaMapper.insert(row);
        } catch (org.springframework.dao.DuplicateKeyException e) {
            SoarApprovalSla found = slaMapper.selectByApprovalId(approvalId);
            if (found != null) return found;
            throw e;
        }
        return row;
    }

    private String recipients() {
        String configured = props.getApprovalSlaEscalateTo() == null ? "" : props.getApprovalSlaEscalateTo().trim();
        return configured;
    }

    private void notify(SoarApproval ap, String title, String content, String to) {
        List<String> rcpts = new ArrayList<>();
        if (to == null || to.isBlank()) {
            if (ap.getRequestedBy() != null) rcpts.add(ap.getRequestedBy());
        } else {
            for (String s : to.split(",")) if (!s.isBlank()) rcpts.add(s.trim());
        }
        NotificationMessage msg = new NotificationMessage();
        msg.setId(IdGen.nextId());
        msg.setTitle(title);
        msg.setContent(content);
        msg.setLevel(3);
        msg.setAlertType("审批SLA");
        msg.setChannelType("MESSAGE");
        msg.setRecipient(String.join(",", rcpts));
        msg.setStatus(0);
        msg.setCreateTime(LocalDateTime.now());
        msg.setDeleted(0);
        messageMapper.insert(msg);
    }
}
