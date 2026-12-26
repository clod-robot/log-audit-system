package com.audit.service;

import com.audit.entity.AlertEvent;
import com.audit.entity.SavedSearch;
import com.audit.entity.ScheduledSearch;
import com.audit.entity.ScheduledSearchRun;
import com.audit.entity.SysUser;
import com.audit.mapper.ScheduledSearchMapper;
import com.audit.mapper.ScheduledSearchRunMapper;
import com.audit.mapper.SysUserMapper;
import com.audit.search.SearchProperties;
import com.audit.search.pipe.PipeEngine;
import com.audit.search.pipe.PipeModel;
import com.audit.security.DataScopeResolver;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.dao.DuplicateKeyException;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/** 定时检索：条件抢占（租约+令牌）、创建者范围重解析、同日告警唯一键去重、失败留痕。 */
@ExtendWith(MockitoExtension.class)
class ScheduledSearchRunnerTest {

    @Mock private SearchProperties props;
    @Mock private ScheduledSearchMapper mapper;
    @Mock private ScheduledSearchRunMapper runMapper;
    @Mock private SavedSearchService savedSearchService;
    @Mock private PipeEngine pipeEngine;
    @Mock private AlertService alertService;
    @Mock private SysUserMapper userMapper;
    @Mock private DataScopeResolver dataScopeResolver;

    private ScheduledSearchRunner runner;
    private ScheduledSearch task;
    private SavedSearch saved;

    @BeforeEach
    void setUp() {
        runner = new ScheduledSearchRunner(props, mapper, runMapper, savedSearchService,
                pipeEngine, alertService, userMapper, dataScopeResolver);
        task = new ScheduledSearch();
        task.setId(11L);
        task.setSavedId(22L);
        task.setName("E2E 定时检索");
        task.setCron("0 * * * * ?");
        task.setNotifyMode("ALERT");
        task.setEnabled(1);
        task.setOwner("alice");
        task.setNextRunAt(LocalDateTime.now().minusMinutes(1));
        saved = new SavedSearch();
        saved.setId(22L);
        saved.setName("保存检索");
        saved.setCreatedBy("alice");
        saved.setPipeQuery("search threatLevel>=4 | head 5");
        saved.setQueryJson("{}");
        when(props.isScheduleEnabled()).thenReturn(true);
        lenient().when(mapper.selectDue(any(LocalDateTime.class), anyInt())).thenReturn(List.of(task));
        lenient().when(mapper.claim(eq(11L), any(LocalDateTime.class), any(LocalDateTime.class), anyString()))
                .thenReturn(1);
        lenient().when(savedSearchService.loadRaw(22L)).thenReturn(saved);
        SysUser creator = new SysUser();
        creator.setId(1L);
        creator.setUsername("alice");
        creator.setRole("ADMIN");
        creator.setStatus(1);
        creator.setNodeCode("node-a");
        lenient().when(userMapper.selectByUsername("alice")).thenReturn(creator);
        lenient().when(dataScopeResolver.resolve(creator)).thenReturn("ALL");
    }

    @Test
    void successCreatesAlertOnceAndWritesTrace() {
        when(pipeEngine.execute(anyString(), anyMap())).thenReturn(new PipeModel.Result(
                "mysql", "rows", List.of(Map.of("id", 1), Map.of("id", 2)), false, 5L));
        doAnswer(inv -> {
            ((AlertEvent) inv.getArgument(0)).setId(42L);
            return null;
        }).when(alertService).createAlert(any());

        runner.run();

        ArgumentCaptor<ScheduledSearchRun> captor = ArgumentCaptor.forClass(ScheduledSearchRun.class);
        verify(runMapper, atLeastOnce()).insert(captor.capture());
        ScheduledSearchRun trace = captor.getAllValues().get(0);
        assertEquals("SUCCESS", trace.getStatus());
        assertEquals(2, trace.getHitCount());
        assertNotNull(trace.getAlertDate());
        verify(runMapper).updateById(argThat(r -> Long.valueOf(42L).equals(r.getAlertId())));
        verify(mapper).finish(eq(11L), anyString(), any(LocalDateTime.class), any(LocalDateTime.class));
    }

    @Test
    void sameDayAlertDeduplicatedByUniqueKey() {
        when(pipeEngine.execute(anyString(), anyMap())).thenReturn(new PipeModel.Result(
                "mysql", "rows", List.of(Map.of("id", 1)), false, 3L));
        // 第一次带 alertDate 的插入触发唯一键冲突，第二次无 alertDate 插入成功
        when(runMapper.insert(any(ScheduledSearchRun.class)))
                .thenThrow(new DuplicateKeyException("uk_sched_alert_day"))
                .thenReturn(1);

        runner.run();

        verify(runMapper, times(2)).insert(any(ScheduledSearchRun.class));
        verify(alertService, never()).createAlert(any());
        verify(runMapper, never()).updateById(any());
        verify(mapper).finish(eq(11L), anyString(), any(LocalDateTime.class), any(LocalDateTime.class));
    }

    @Test
    void failureIsTracedAndDoesNotCreateAlert() {
        when(pipeEngine.execute(anyString(), anyMap())).thenThrow(new IllegalStateException("ES down"));

        runner.run();

        ArgumentCaptor<ScheduledSearchRun> captor = ArgumentCaptor.forClass(ScheduledSearchRun.class);
        verify(runMapper).insert(captor.capture());
        assertEquals("FAILED", captor.getValue().getStatus());
        assertTrue(captor.getValue().getErrorMsg().contains("ES down"));
        verify(alertService, never()).createAlert(any());
        verify(mapper).finish(eq(11L), anyString(), any(LocalDateTime.class), any(LocalDateTime.class));
    }

    @Test
    void disabledCreatorDisablesTaskFailClosed() {
        when(userMapper.selectByUsername("alice")).thenReturn(null);

        runner.run();

        verify(pipeEngine, never()).execute(anyString(), anyMap());
        ArgumentCaptor<ScheduledSearchRun> captor = ArgumentCaptor.forClass(ScheduledSearchRun.class);
        verify(runMapper).insert(captor.capture());
        assertEquals("FAILED", captor.getValue().getStatus());
        verify(mapper).disableByClaim(eq(11L), anyString(), any(LocalDateTime.class));
        verify(mapper, never()).finish(anyLong(), anyString(), any(), any());
    }

    @Test
    void claimLostSkipsExecution() {
        when(mapper.claim(eq(11L), any(LocalDateTime.class), any(LocalDateTime.class), anyString()))
                .thenReturn(0);
        runner.run();
        verify(pipeEngine, never()).execute(anyString(), anyMap());
        verify(runMapper, never()).insert(any(ScheduledSearchRun.class));
    }

    @Test
    void selfScopeCreatorCannotRunOthersSavedSearch() {
        SysUser creator = new SysUser();
        creator.setId(2L);
        creator.setUsername("bob");
        creator.setRole("AUDIT_ADMIN");
        creator.setStatus(1);
        when(userMapper.selectByUsername("alice")).thenReturn(creator);
        when(dataScopeResolver.resolve(creator)).thenReturn("SELF");

        runner.run();

        verify(pipeEngine, never()).execute(anyString(), anyMap());
        ArgumentCaptor<ScheduledSearchRun> captor = ArgumentCaptor.forClass(ScheduledSearchRun.class);
        verify(runMapper).insert(captor.capture());
        assertEquals("FAILED", captor.getValue().getStatus());
        verify(mapper).disableByClaim(eq(11L), anyString(), any(LocalDateTime.class));
    }

    @Test
    void disabledSchedulerDoesNothing() {
        when(props.isScheduleEnabled()).thenReturn(false);
        runner.run();
        verify(mapper, never()).selectDue(any(LocalDateTime.class), anyInt());
    }
}
