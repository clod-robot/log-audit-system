package com.audit.soar;

import com.audit.entity.NotificationMessage;
import com.audit.entity.SoarApproval;
import com.audit.entity.SoarApprovalSla;
import com.audit.mapper.NotificationMessageMapper;
import com.audit.mapper.SoarApprovalMapper;
import com.audit.mapper.SoarApprovalSlaMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.LocalDateTime;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/** G8 审批 SLA：到期前提醒、超时升级、并发抢占与开关（提醒/升级各只执行一次）。 */
@ExtendWith(MockitoExtension.class)
class ApprovalSlaServiceTest {

    @Mock private SoarProperties props;
    @Mock private SoarApprovalMapper approvalMapper;
    @Mock private SoarApprovalSlaMapper slaMapper;
    @Mock private NotificationMessageMapper messageMapper;
    @Mock private ObjectProvider<TransactionTemplate> txProvider;

    private ApprovalSlaService service;

    @BeforeEach
    void setUp() {
        lenient().when(txProvider.getIfAvailable()).thenReturn(null);
        service = new ApprovalSlaService(props, approvalMapper, slaMapper, messageMapper, txProvider);
        lenient().when(props.isApprovalSlaEnabled()).thenReturn(true);
        lenient().when(props.getApprovalSlaEscalateTo()).thenReturn("sec_admin");
    }

    private SoarApproval approval(LocalDateTime expire) {
        SoarApproval ap = new SoarApproval();
        ap.setId(99L);
        ap.setExpireTime(expire);
        ap.setActionName("封禁IP");
        ap.setRequestedBy("admin");
        return ap;
    }

    @Test
    void remindsBeforeDeadline() {
        when(props.getApprovalSlaReminderMinutes()).thenReturn(30);
        when(props.getApprovalSlaEscalationMinutes()).thenReturn(0);
        when(approvalMapper.selectPendingWithDeadline(anyInt()))
                .thenReturn(List.of(approval(LocalDateTime.now().plusMinutes(10))));
        when(slaMapper.selectByApprovalId(99L)).thenReturn(null);
        when(slaMapper.markReminded(eq(99L), any(LocalDateTime.class))).thenReturn(1);

        service.scan();

        ArgumentCaptor<NotificationMessage> msg = ArgumentCaptor.forClass(NotificationMessage.class);
        verify(messageMapper).insert(msg.capture());
        assertEquals("审批即将超时", msg.getValue().getTitle());
        verify(slaMapper).markReminded(eq(99L), any(LocalDateTime.class));
        verify(approvalMapper, never()).extendExpire(anyLong(), any(), anyString(), any());
    }

    @Test
    void reminderNotDuplicatedWhenClaimLost() {
        when(props.getApprovalSlaReminderMinutes()).thenReturn(30);
        when(props.getApprovalSlaEscalationMinutes()).thenReturn(0);
        when(approvalMapper.selectPendingWithDeadline(anyInt()))
                .thenReturn(List.of(approval(LocalDateTime.now().plusMinutes(10))));
        when(slaMapper.selectByApprovalId(99L)).thenReturn(null);
        when(slaMapper.markReminded(eq(99L), any(LocalDateTime.class))).thenReturn(0);

        service.scan();

        verify(messageMapper, never()).insert(any(NotificationMessage.class));
    }

    @Test
    void escalatesAfterDeadlineWithCas() {
        when(props.getApprovalSlaReminderMinutes()).thenReturn(0);
        when(props.getApprovalSlaEscalationMinutes()).thenReturn(10);
        LocalDateTime oldExpire = LocalDateTime.now().minusMinutes(1);
        when(approvalMapper.selectPendingWithDeadline(anyInt()))
                .thenReturn(List.of(approval(oldExpire)));
        when(slaMapper.selectByApprovalId(99L)).thenReturn(null);
        when(approvalMapper.extendExpire(eq(99L), any(LocalDateTime.class), anyString(), eq(oldExpire)))
                .thenReturn(1);
        when(slaMapper.markEscalated(eq(99L), any(LocalDateTime.class), eq("sec_admin"))).thenReturn(1);

        service.scan();

        verify(approvalMapper).extendExpire(eq(99L), any(LocalDateTime.class), anyString(), eq(oldExpire));
        verify(slaMapper).markEscalated(eq(99L), any(LocalDateTime.class), eq("sec_admin"));
        ArgumentCaptor<NotificationMessage> msg = ArgumentCaptor.forClass(NotificationMessage.class);
        verify(messageMapper).insert(msg.capture());
        assertEquals("审批超时已升级", msg.getValue().getTitle());
        assertTrue(msg.getValue().getRecipient().contains("sec_admin"));
    }

    @Test
    void escalationSkippedWhenCasLost() {
        when(props.getApprovalSlaReminderMinutes()).thenReturn(0);
        when(props.getApprovalSlaEscalationMinutes()).thenReturn(10);
        when(approvalMapper.selectPendingWithDeadline(anyInt()))
                .thenReturn(List.of(approval(LocalDateTime.now().minusMinutes(1))));
        when(slaMapper.selectByApprovalId(99L)).thenReturn(null);
        when(approvalMapper.extendExpire(eq(99L), any(LocalDateTime.class), anyString(), any()))
                .thenReturn(0);

        service.scan();

        verify(slaMapper, never()).markEscalated(anyLong(), any(), anyString());
        verify(messageMapper, never()).insert(any(NotificationMessage.class));
    }

    @Test
    void escalationAbortedWhenSlaClaimLost() {
        when(props.getApprovalSlaReminderMinutes()).thenReturn(0);
        when(props.getApprovalSlaEscalationMinutes()).thenReturn(10);
        when(approvalMapper.selectPendingWithDeadline(anyInt()))
                .thenReturn(List.of(approval(LocalDateTime.now().minusMinutes(1))));
        when(slaMapper.selectByApprovalId(99L)).thenReturn(null);
        when(approvalMapper.extendExpire(eq(99L), any(LocalDateTime.class), anyString(), any()))
                .thenReturn(1);
        when(slaMapper.markEscalated(eq(99L), any(LocalDateTime.class), anyString())).thenReturn(0);

        service.scan();

        verify(messageMapper, never()).insert(any(NotificationMessage.class));
    }

    @Test
    void existingEscalatedSlaNotProcessedAgain() {
        when(props.getApprovalSlaReminderMinutes()).thenReturn(0);
        when(props.getApprovalSlaEscalationMinutes()).thenReturn(10);
        when(approvalMapper.selectPendingWithDeadline(anyInt()))
                .thenReturn(List.of(approval(LocalDateTime.now().minusMinutes(1))));
        SoarApprovalSla existing = new SoarApprovalSla();
        existing.setApprovalId(99L);
        existing.setEscalatedAt(LocalDateTime.now().minusMinutes(5));
        when(slaMapper.selectByApprovalId(99L)).thenReturn(existing);

        service.scan();

        verify(approvalMapper, never()).extendExpire(anyLong(), any(), anyString(), any());
        verify(messageMapper, never()).insert(any(NotificationMessage.class));
    }

    @Test
    void disabledSlaDoesNotScan() {
        when(props.isApprovalSlaEnabled()).thenReturn(false);
        service.scan();
        verify(approvalMapper, never()).selectPendingWithDeadline(anyInt());
    }
}
