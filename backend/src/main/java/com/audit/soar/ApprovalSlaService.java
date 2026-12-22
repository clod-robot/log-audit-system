package com.audit.soar;

import com.audit.entity.NotificationMessage;
import com.audit.entity.SoarApproval;
import com.audit.entity.SoarApprovalSla;
import com.audit.mapper.NotificationMessageMapper;
import com.audit.mapper.SoarApprovalMapper;
import com.audit.mapper.SoarApprovalSlaMapper;
import com.audit.mybatis.IdGen;
import com.audit.utils.RoleGuard;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

/**
 * G8 审批 SLA：到期前提醒 + 超时升级（自动延长截止时间并把升级通知发到指定审批人）。
 *
 * <p>只做站内消息与截止时间延长，不改变审批权限（仍由原有 decide 的角色校验把关）。
 * 提醒与升级各自只执行一次，由 soar_approval_sla 行与唯一键保证幂等。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class ApprovalSlaService {

    private static final int BATCH = 200;

    private final SoarProperties props;
    private final SoarApprovalMapper approvalMapper;
    private final SoarApprovalSlaMapper slaMapper;
    private final NotificationMessageMapper messageMapper;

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
            sla = ensureSla(sla, ap.getId(), now);
            sla.setRemindedAt(now);
            sla.setStatus("REMINDED");
            slaMapper.updateById(sla);
            notify(ap, "审批即将超时", "审批单 " + ap.getId() + "（" + ap.getActionName()
                    + "）将在 " + remindMinutes + " 分钟内超时，请尽快处理。");
        }

        if (escalationMinutes > 0 && !ap.getExpireTime().isAfter(now)
                && (sla == null || sla.getEscalatedAt() == null)) {
            String recipients = recipients();
            int affected = approvalMapper.extendExpire(ap.getId(), now.plusMinutes(escalationMinutes),
                    "；审批超时，已自动升级并延长 " + escalationMinutes + " 分钟");
            if (affected == 0) return; // 已被人工处理
            sla = ensureSla(sla, ap.getId(), now);
            sla.setEscalatedAt(now);
            sla.setEscalatedTo(recipients);
            sla.setStatus("ESCALATED");
            slaMapper.updateById(sla);
            notify(ap, "审批超时已升级", "审批单 " + ap.getId() + "（" + ap.getActionName()
                    + "）已超时，现已转交 " + (recipients.isBlank() ? "审批人" : recipients)
                    + " 并延长 " + escalationMinutes + " 分钟。");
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

    private void notify(SoarApproval ap, String title, String content) {
        String to = recipients();
        List<String> rcpts = new ArrayList<>();
        if (to.isBlank() && ap.getRequestedBy() != null) rcpts.add(ap.getRequestedBy());
        for (String s : to.split(",")) if (!s.isBlank()) rcpts.add(s.trim());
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
