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

import java.time.LocalDateTime;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/** G8 审批 SLA：到期前提醒、超时升级与开关（提醒/升级各只执行一次）。 */
@ExtendWith(MockitoExtension.class)
class ApprovalSlaServiceTest {

    @Mock private SoarProperties props;
    @Mock private SoarApprovalMapper approvalMapper;
    @Mock private SoarApprovalSlaMapper slaMapper;
    @Mock private NotificationMessageMapper messageMapper;

    private ApprovalSlaService service;

    @BeforeEach
    void setUp() {
        service = new ApprovalSlaService(props, approvalMapper, slaMapper, messageMapper);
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

        service.scan();

        ArgumentCaptor<NotificationMessage> msg = ArgumentCaptor.forClass(NotificationMessage.class);
        verify(messageMapper).insert(msg.capture());
        assertEquals("审批即将超时", msg.getValue().getTitle());
        ArgumentCaptor<SoarApprovalSla> sla = ArgumentCaptor.forClass(SoarApprovalSla.class);
        verify(slaMapper).updateById(sla.capture());
        assertNotNull(sla.getValue().getRemindedAt());
        verify(approvalMapper, never()).extendExpire(anyLong(), any(), anyString());
    }

    @Test
    void escalatesAfterDeadline() {
        when(props.getApprovalSlaReminderMinutes()).thenReturn(0);
        when(props.getApprovalSlaEscalationMinutes()).thenReturn(10);
        when(approvalMapper.selectPendingWithDeadline(anyInt()))
                .thenReturn(List.of(approval(LocalDateTime.now().minusMinutes(1))));
        when(slaMapper.selectByApprovalId(99L)).thenReturn(null);
        when(approvalMapper.extendExpire(eq(99L), any(LocalDateTime.class), anyString())).thenReturn(1);

        service.scan();

        verify(approvalMapper).extendExpire(eq(99L), any(LocalDateTime.class), anyString());
        ArgumentCaptor<NotificationMessage> msg = ArgumentCaptor.forClass(NotificationMessage.class);
        verify(messageMapper).insert(msg.capture());
        assertEquals("审批超时已升级", msg.getValue().getTitle());
        assertTrue(msg.getValue().getRecipient().contains("sec_admin"));
    }

    @Test
    void disabledSlaDoesNotScan() {
        when(props.isApprovalSlaEnabled()).thenReturn(false);
        service.scan();
        verify(approvalMapper, never()).selectPendingWithDeadline(anyInt());
    }
}
