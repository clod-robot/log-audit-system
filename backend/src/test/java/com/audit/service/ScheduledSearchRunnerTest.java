package com.audit.service;

import com.audit.entity.AlertEvent;
import com.audit.entity.SavedSearch;
import com.audit.entity.ScheduledSearch;
import com.audit.entity.ScheduledSearchRun;
import com.audit.mapper.ScheduledSearchMapper;
import com.audit.mapper.ScheduledSearchRunMapper;
import com.audit.search.SearchProperties;
import com.audit.search.pipe.PipeEngine;
import com.audit.search.pipe.PipeModel;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/** 定时检索：条件抢占、命中告警（同日去重）、失败留痕与下次执行时间写回。 */
@ExtendWith(MockitoExtension.class)
class ScheduledSearchRunnerTest {

    @Mock private SearchProperties props;
    @Mock private ScheduledSearchMapper mapper;
    @Mock private ScheduledSearchRunMapper runMapper;
    @Mock private SavedSearchService savedSearchService;
    @Mock private PipeEngine pipeEngine;
    @Mock private AlertService alertService;

    private ScheduledSearchRunner runner;
    private ScheduledSearch task;

    @BeforeEach
    void setUp() {
        runner = new ScheduledSearchRunner(props, mapper, runMapper, savedSearchService,
                pipeEngine, alertService);
        task = new ScheduledSearch();
        task.setId(11L);
        task.setSavedId(22L);
        task.setName("E2E 定时检索");
        task.setCron("0 * * * * ?");
        task.setNotifyMode("ALERT");
        task.setEnabled(1);
        task.setNextRunAt(LocalDateTime.now().minusMinutes(1));
        SavedSearch saved = new SavedSearch();
        saved.setId(22L);
        saved.setName("保存检索");
        saved.setPipeQuery("search threatLevel>=4 | head 5");
        saved.setQueryJson("{}");
        when(props.isScheduleEnabled()).thenReturn(true);
        lenient().when(mapper.selectDue(any(LocalDateTime.class), anyInt())).thenReturn(List.of(task));
        lenient().when(mapper.claim(eq(11L), any(LocalDateTime.class))).thenReturn(1);
        lenient().when(savedSearchService.require(22L)).thenReturn(saved);
    }

    @Test
    void successCreatesAlertOnceAndWritesTrace() {
        when(pipeEngine.execute(anyString(), anyMap())).thenReturn(new PipeModel.Result(
                "mysql", "rows", List.of(Map.of("id", 1), Map.of("id", 2)), false, 5L));
        when(runMapper.countAlertSince(eq(11L), any(LocalDateTime.class))).thenReturn(0L);
        doAnswer(inv -> {
            ((AlertEvent) inv.getArgument(0)).setId(42L);
            return null;
        }).when(alertService).createAlert(any());

        runner.run();

        ArgumentCaptor<ScheduledSearchRun> captor = ArgumentCaptor.forClass(ScheduledSearchRun.class);
        verify(runMapper).insert(captor.capture());
        assertEquals("SUCCESS", captor.getValue().getStatus());
        assertEquals(2, captor.getValue().getHitCount());
        assertEquals(42L, captor.getValue().getAlertId());
        verify(mapper).finish(eq(11L), any(LocalDateTime.class), any(LocalDateTime.class));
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
        verify(mapper).finish(eq(11L), any(LocalDateTime.class), any(LocalDateTime.class));
    }

    @Test
    void disabledSchedulerDoesNothing() {
        when(props.isScheduleEnabled()).thenReturn(false);
        runner.run();
        verify(mapper, never()).selectDue(any(LocalDateTime.class), anyInt());
    }
}
