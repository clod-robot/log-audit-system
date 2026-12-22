package com.audit.service;

import com.audit.entity.SavedSearch;
import com.audit.mapper.SavedSearchMapper;
import com.audit.search.pipe.PipeEngine;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/** 保存的检索：保存前语法校验、基础条件 JSON 规范化、改名/删除。 */
@ExtendWith(MockitoExtension.class)
class SavedSearchServiceTest {

    @Mock
    private SavedSearchMapper mapper;
    @Mock
    private PipeEngine pipeEngine;

    @Test
    void createValidatesPipeAndNormalizesQueryJson() {
        SavedSearchService service = new SavedSearchService(mapper, pipeEngine);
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
    void createRejectsInvalidPipeBeforeInsert() {
        SavedSearchService service = new SavedSearchService(mapper, pipeEngine);
        doThrow(new IllegalArgumentException("不支持的管道段")).when(pipeEngine).validate(anyString());
        assertThrows(IllegalArgumentException.class,
                () -> service.create("x", "search threatLevel=4 | eval x=1", "{}", "admin"));
        verify(mapper, never()).insert(any());
    }

    @Test
    void renameAndDeleteUseLogicalDelete() {
        SavedSearchService service = new SavedSearchService(mapper, pipeEngine);
        SavedSearch e = new SavedSearch();
        e.setId(1L);
        e.setName("old");
        when(mapper.selectById(1L)).thenReturn(e);
        service.rename(1L, "new");
        assertEquals("new", e.getName());
        when(mapper.deleteById(1L)).thenReturn(1);
        assertTrue(service.delete(1L));
    }
}
