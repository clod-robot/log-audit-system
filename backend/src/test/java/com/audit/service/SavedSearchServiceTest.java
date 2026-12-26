package com.audit.service;

import com.audit.entity.SavedSearch;
import com.audit.mapper.SavedSearchMapper;
import com.audit.mapper.ScheduledSearchMapper;
import com.audit.search.pipe.PipeEngine;
import com.audit.security.DataScopeContext;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.access.AccessDeniedException;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/** 保存的检索：保存前语法校验、基础条件 JSON 规范化、改名/删除、对象级授权。 */
@ExtendWith(MockitoExtension.class)
class SavedSearchServiceTest {

    @Mock
    private SavedSearchMapper mapper;
    @Mock
    private PipeEngine pipeEngine;
    @Mock
    private ScheduledSearchMapper scheduledSearchMapper;

    @AfterEach
    void clearScope() {
        DataScopeContext.clear();
    }

    private SavedSearchService service() {
        return new SavedSearchService(mapper, pipeEngine, scheduledSearchMapper);
    }

    @Test
    void createValidatesPipeAndNormalizesQueryJson() {
        SavedSearchService service = service();
        doNothing().when(pipeEngine).validate(anyString());
        SavedSearch saved = service.create(" 高危登录 ", " search threatLevel>=4 | head 5 ",
                "{\"keyword\":\"admin\"}", "admin");
        ArgumentCaptor<SavedSearch> captor = ArgumentCaptor.forClass(SavedSearch.class);
        verify(mapper).insert(captor.capture());
        assertEquals("高危登录", captor.getValue().getName());
        assertEquals("search threatLevel>=4 | head 5", captor.getValue().getPipeQuery());
        assertTrue(captor.getValue().getQueryJson().contains("admin"));
        assertEquals(0, captor.getValue().getDeleted());
        assertEquals(saved.getId(), captor.getValue().getId());
    }

    @Test
    void createSnapshotsCreatorScopeAndNode() {
        DataScopeContext.set(new DataScopeContext.Info("alice", "AUDIT_ADMIN", "SELF", "node-a"));
        SavedSearchService service = service();
        doNothing().when(pipeEngine).validate(anyString());
        service.create("n", "search level=1", "{}", "alice");
        ArgumentCaptor<SavedSearch> captor = ArgumentCaptor.forClass(SavedSearch.class);
        verify(mapper).insert(captor.capture());
        assertEquals("SELF", captor.getValue().getCreatorScope());
        assertEquals("node-a", captor.getValue().getNodeCode());
    }

    @Test
    void createRejectsInvalidPipeBeforeInsert() {
        SavedSearchService service = service();
        doThrow(new IllegalArgumentException("不支持的管道段")).when(pipeEngine).validate(anyString());
        assertThrows(IllegalArgumentException.class,
                () -> service.create("x", "search threatLevel=4 | eval x=1", "{}", "admin"));
        verify(mapper, never()).insert(any());
    }

    @Test
    void renameAndDeleteUseLogicalDelete() {
        SavedSearchService service = service();
        SavedSearch e = new SavedSearch();
        e.setId(1L);
        e.setName("old");
        when(mapper.selectById(1L)).thenReturn(e);
        service.rename(1L, "new");
        assertEquals("new", e.getName());
        when(mapper.deleteById(1L)).thenReturn(1);
        assertTrue(service.delete(1L));
    }

    @Test
    void deleteRejectedWhenScheduledSearchDependsOnIt() {
        SavedSearchService service = service();
        SavedSearch e = new SavedSearch();
        e.setId(1L);
        when(mapper.selectById(1L)).thenReturn(e);
        when(scheduledSearchMapper.countBySavedId(1L)).thenReturn(2L);
        assertThrows(IllegalArgumentException.class, () -> service.delete(1L));
        verify(mapper, never()).deleteById(anyLong());
    }

    @Test
    void selfScopeCannotAccessOthersObject() {
        DataScopeContext.set(new DataScopeContext.Info("bob", "AUDIT_ADMIN", "SELF", "node-a"));
        SavedSearchService service = service();
        SavedSearch e = new SavedSearch();
        e.setId(9L);
        e.setCreatedBy("alice");
        e.setCreatorScope("ALL");
        e.setNodeCode("node-a");
        when(mapper.selectById(9L)).thenReturn(e);
        assertThrows(AccessDeniedException.class, () -> service.require(9L));
        assertThrows(AccessDeniedException.class, () -> service.rename(9L, "x"));
        assertThrows(AccessDeniedException.class, () -> service.execute(9L));
    }

    @Test
    void selfScopeCanAccessOwnObject() {
        DataScopeContext.set(new DataScopeContext.Info("alice", "AUDIT_ADMIN", "SELF", "node-a"));
        SavedSearchService service = service();
        SavedSearch e = new SavedSearch();
        e.setId(9L);
        e.setCreatedBy("alice");
        e.setCreatorScope("SELF");
        e.setNodeCode("node-a");
        when(mapper.selectById(9L)).thenReturn(e);
        assertNotNull(service.require(9L));
    }

    @Test
    void nodeScopeDeniedWhenObjectNodeMissing() {
        DataScopeContext.set(new DataScopeContext.Info("alice", "ADMIN", "NODE", "node-a"));
        SavedSearchService service = service();
        SavedSearch e = new SavedSearch();
        e.setId(9L);
        e.setCreatedBy("alice");
        e.setNodeCode(null);
        when(mapper.selectById(9L)).thenReturn(e);
        assertThrows(AccessDeniedException.class, () -> service.require(9L));
    }

    @Test
    void listUsesScopeFilter() {
        DataScopeContext.set(new DataScopeContext.Info("alice", "AUDIT_ADMIN", "SELF", "node-a"));
        SavedSearchService service = service();
        when(mapper.selectPage(0, 20, "alice", null, false)).thenReturn(java.util.List.of());
        when(mapper.countAll("alice", null, false)).thenReturn(0L);
        service.list(1, 20);
        verify(mapper).selectPage(0, 20, "alice", null, false);
    }
}
