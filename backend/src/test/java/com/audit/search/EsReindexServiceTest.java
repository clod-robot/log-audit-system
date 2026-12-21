package com.audit.search;

import com.audit.mapper.AuditLogMapper;
import org.elasticsearch.client.RestClient;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * 重建服务状态机的基础测试：初始状态、参数校验前置失败时不得残留 running 标志，
 * 避免把重建任务卡死。真正的 ES 蓝绿流程由集成环境验证。
 */
class EsReindexServiceTest {

    private EsReindexService service(EsIndexManager indexManager) {
        return new EsReindexService(mock(AuditLogMapper.class), new EsDocumentMapper(),
                indexManager, mock(RestClient.class), new SearchProperties(),
                mock(ArchiveReplayService.class));
    }

    @Test
    void statusStartsIdle() {
        Map<String, Object> s = service(mock(EsIndexManager.class)).status();
        assertEquals(false, s.get("running"));
        assertEquals("IDLE", s.get("phase"));
        assertEquals("never", s.get("lastResult"));
        assertEquals("audit-log-fulltext", s.get("index"));
    }

    @Test
    void invalidAnalyzerRejectedBeforeTouchingEs() {
        EsReindexService s = service(mock(EsIndexManager.class));
        assertThrows(IllegalArgumentException.class, () -> s.startRebuild("bogus"));
        assertEquals(false, s.status().get("running"));
        assertEquals("IDLE", s.status().get("phase"));
    }

    @Test
    void ikAnalyzerRequiresPluginAndReleasesRunningFlag() {
        EsIndexManager im = mock(EsIndexManager.class);
        when(im.ikInstalled()).thenReturn(false);
        EsReindexService s = service(im);
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> s.startRebuild("ik_smart"));
        assertTrue(e.getMessage().contains("analysis-ik"));
        assertEquals(false, s.status().get("running"));
        assertEquals("IDLE", s.status().get("phase"));
    }
}
