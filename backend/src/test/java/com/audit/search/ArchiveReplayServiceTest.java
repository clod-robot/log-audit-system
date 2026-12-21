package com.audit.search;

import com.audit.entity.AuditLog;
import com.audit.entity.LogArchiveManifest;
import com.audit.mapper.LogArchiveManifestMapper;
import com.audit.storage.lifecycle.GzipCodec;
import com.audit.storage.lifecycle.HashChain;
import com.audit.storage.lifecycle.LifecycleStorageProperties;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;

/**
 * 归档回灌读取器测试：字段还原、ISO 时间转换、eventId 兜底、哈希校验跳过、按 id 切分统计。
 */
class ArchiveReplayServiceTest {

    @TempDir
    Path tempDir;

    private LogArchiveManifest manifest(String archiveId, Path file) {
        LogArchiveManifest m = new LogArchiveManifest();
        m.setArchiveId(archiveId);
        m.setFilePath(file.toAbsolutePath().toString());
        m.setPartitionDate(LocalDate.of(2026, 12, 20));
        m.setStatus("SEALED");
        return m;
    }

    /** 写一个 gzip 归档，行内容为归档 NDJSON；返回其 manifest（校验和/链正确） */
    private LogArchiveManifest writeArchive(String archiveId, String prefix, List<String> lines) throws Exception {
        Path file = tempDir.resolve(archiveId + ".log.gz");
        try (OutputStream out = GzipCodec.newOutput(Files.newOutputStream(file), 6)) {
            for (String line : lines) {
                out.write((line + "\n").getBytes(StandardCharsets.UTF_8));
            }
        }
        LogArchiveManifest m = manifest(archiveId, file);
        String checksum = HashChain.sha256(file);
        m.setChecksum(checksum);
        m.setPrevHash(HashChain.GENESIS);
        m.setChainHash(HashChain.chain(m.getPrevHash(), checksum, archiveId));
        return m;
    }

    private ArchiveReplayService service(LogArchiveManifestMapper mapper,
                                         LifecycleStorageProperties props) {
        return new ArchiveReplayService(mapper, props);
    }

    private void allowPaths(LifecycleStorageProperties props) {
        // 让 requireStorageFile 直接返回入参路径（测试归档都在 tempDir，无越界风险）
        when(props.requireStorageFile(anyString())).thenAnswer(inv -> {
            String path = inv.getArgument(0);
            return java.nio.file.Paths.get(path);
        });
    }

    @Test
    void restoresFieldsIsoTimeAndEventId() throws Exception {
        String line = "{\"id\":100,\"eventId\":\"EVT-abc\",\"logTime\":\"2026-12-20T10:15:30\","
                + "\"logType\":\"syslog\",\"sourceIp\":\"10.0.0.1\",\"userName\":\"alice\","
                + "\"rawMessage\":\"login ok\",\"threatLevel\":2,\"riskScore\":80,"
                + "\"extraJson\":\"{\\\"k\\\":1}\",\"watermark\":\"wm-1\"}";
        LogArchiveManifest m = writeArchive("ARC-20261220-001", "x", List.of(line));

        LogArchiveManifestMapper mapper = mock(LogArchiveManifestMapper.class);
        when(mapper.selectActiveOrderByPartitionDate()).thenReturn(List.of(m));
        LifecycleStorageProperties props = mock(LifecycleStorageProperties.class);
        allowPaths(props);

        List<AuditLog> all = new ArrayList<>();
        ArchiveReplayService.ReplayStats stats = service(mapper, props).replayAll(500, batch -> all.addAll(batch));

        assertEquals(1, stats.archivesScanned);
        assertEquals(0, stats.archivesSkipped);
        assertEquals(1, stats.records);
        assertEquals(100L, stats.maxId);
        assertEquals(1, all.size());
        AuditLog e = all.get(0);
        assertEquals(100L, e.getId());
        assertEquals("EVT-abc", e.getEventId());
        assertEquals("10.0.0.1", e.getSourceIp());
        assertEquals("alice", e.getUserName());
        assertEquals("login ok", e.getRawMessage());
        assertEquals(2, e.getThreatLevel());
        assertEquals(80, e.getRiskScore());
        assertEquals("{\"k\":1}", e.getExtraJson());
        // ISO 时间被还原为 LocalDateTime，供 EsDocumentMapper 格式化成 ES 期望格式
        assertEquals(LocalDateTime.of(2026, 12, 20, 10, 15, 30), e.getLogTime());
    }

    @Test
    void legacyArchiveWithoutEventIdKeepsNullForIdFallback() throws Exception {
        String line = "{\"id\":7,\"logTime\":\"2026-12-19T08:00:00\",\"rawMessage\":\"old\"}";
        LogArchiveManifest m = writeArchive("ARC-20261219-001", "x", List.of(line));

        LogArchiveManifestMapper mapper = mock(LogArchiveManifestMapper.class);
        when(mapper.selectActiveOrderByPartitionDate()).thenReturn(List.of(m));
        LifecycleStorageProperties props = mock(LifecycleStorageProperties.class);
        allowPaths(props);

        List<AuditLog> all = new ArrayList<>();
        ArchiveReplayService.ReplayStats stats = service(mapper, props).replayAll(500, batch -> all.addAll(batch));

        assertEquals(1, stats.records);
        assertEquals(7L, stats.maxId);
        assertNull(all.get(0).getEventId(), "历史归档无 eventId 时保持 null，由写入方按主键 id 兜底");
    }

    @Test
    void corruptedArchiveIsSkippedNotReplayed() throws Exception {
        Path file = tempDir.resolve("ARC-bad.log.gz");
        try (OutputStream out = GzipCodec.newOutput(Files.newOutputStream(file), 6)) {
            out.write("{\"id\":1,\"rawMessage\":\"x\"}\n".getBytes(StandardCharsets.UTF_8));
        }
        LogArchiveManifest m = manifest("ARC-bad", file);
        m.setChecksum("deadbeef"); // 故意错误校验和
        m.setPrevHash(HashChain.GENESIS);
        m.setChainHash(HashChain.chain(m.getPrevHash(), "deadbeef", "ARC-bad"));

        LogArchiveManifestMapper mapper = mock(LogArchiveManifestMapper.class);
        when(mapper.selectActiveOrderByPartitionDate()).thenReturn(List.of(m));
        LifecycleStorageProperties props = mock(LifecycleStorageProperties.class);
        allowPaths(props);

        List<AuditLog> all = new ArrayList<>();
        ArchiveReplayService.ReplayStats stats = service(mapper, props).replayAll(500, batch -> all.addAll(batch));

        assertEquals(0, stats.archivesScanned);
        assertEquals(1, stats.archivesSkipped);
        assertEquals(0, stats.records);
        assertTrue(all.isEmpty());
    }

    @Test
    void pathEscapeArchiveIsSkipped() throws Exception {
        LogArchiveManifest m = manifest("ARC-escape", tempDir.resolve("whatever.gz"));
        m.setChecksum("x");
        m.setPrevHash(HashChain.GENESIS);
        m.setChainHash("y");

        LogArchiveManifestMapper mapper = mock(LogArchiveManifestMapper.class);
        when(mapper.selectActiveOrderByPartitionDate()).thenReturn(List.of(m));
        LifecycleStorageProperties props = mock(LifecycleStorageProperties.class);
        when(props.requireStorageFile(anyString())).thenThrow(new IllegalArgumentException("路径越界"));

        List<AuditLog> all = new ArrayList<>();
        ArchiveReplayService.ReplayStats stats = service(mapper, props).replayAll(500, batch -> all.addAll(batch));

        assertEquals(1, stats.archivesSkipped);
        assertEquals(0, stats.records);
        assertTrue(all.isEmpty());
    }

    @Test
    void maxIdAcrossMultipleArchivesSupportsMysqlSplit() throws Exception {
        LogArchiveManifest a1 = writeArchive("ARC-20261218-001", "x",
                List.of("{\"id\":5,\"rawMessage\":\"a\"}", "{\"id\":9,\"rawMessage\":\"b\"}"));
        LogArchiveManifest a2 = writeArchive("ARC-20261219-001", "x",
                List.of("{\"id\":3,\"rawMessage\":\"c\"}", "{\"id\":12,\"rawMessage\":\"d\"}"));

        LogArchiveManifestMapper mapper = mock(LogArchiveManifestMapper.class);
        when(mapper.selectActiveOrderByPartitionDate()).thenReturn(List.of(a1, a2));
        LifecycleStorageProperties props = mock(LifecycleStorageProperties.class);
        allowPaths(props);

        List<AuditLog> all = new ArrayList<>();
        ArchiveReplayService.ReplayStats stats = service(mapper, props).replayAll(2, batch -> all.addAll(batch));

        assertEquals(2, stats.archivesScanned);
        assertEquals(4, stats.records);
        assertEquals(12L, stats.maxId, "最大 id 作为 MySQL 补尾起点，避免归档与 MySQL 重叠");
    }

    @Test
    void emptyArchivesReturnZeroStats() throws Exception {
        LogArchiveManifestMapper mapper = mock(LogArchiveManifestMapper.class);
        when(mapper.selectActiveOrderByPartitionDate()).thenReturn(List.of());
        LifecycleStorageProperties props = mock(LifecycleStorageProperties.class);

        ArchiveReplayService.ReplayStats stats = service(mapper, props).replayAll(500, batch -> fail("不应回调"));
        assertEquals(0, stats.archivesScanned);
        assertEquals(0, stats.records);
        assertEquals(0L, stats.maxId);
    }
}
