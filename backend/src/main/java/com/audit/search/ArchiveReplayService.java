package com.audit.search;

import com.audit.entity.AuditLog;
import com.audit.entity.LogArchiveManifest;
import com.audit.mapper.LogArchiveManifestMapper;
import com.audit.storage.lifecycle.GzipCodec;
import com.audit.storage.lifecycle.HashChain;
import com.audit.storage.lifecycle.LifecycleStorageProperties;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Service;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

/**
 * 归档回灌读取器：把历史归档 NDJSON（gzip）还原为 {@link AuditLog}，供全量重建写入 ES。
 *
 * <p>背景：MySQL 采用短留 + 归档，ES 承载一年历史。{@code /reindex} 全量重建时若只从 MySQL
 * 短留期回灌，一年前的历史将丢失。本服务读取归档体系（按天 gzip + SHA-256 哈希链）作为
 * 历史数据源，与 MySQL 回灌互补，恢复完整历史。</p>
 *
 * <p>安全与完整性：</p>
 * <ul>
 *   <li>路径必须经 {@link LifecycleStorageProperties#requireStorageFile(String)} 校验，越界归档跳过；</li>
 *   <li>回灌前校验归档文件 SHA-256 与链哈希，损坏/被篡改的归档跳过并告警，不污染新索引；</li>
 *   <li>流式解压逐行读取，不整日驻留内存。</li>
 * </ul>
 *
 * <p>字段还原：归档 NDJSON 是精简 map。新归档含 {@code eventId}（与在线写入 _id 一致，幂等），
 * 历史归档无该字段时保持 null，由写入方按主键 id 兜底。{@code logTime} 为 ISO 字符串，
 * 由 Jackson JavaTimeModule 解析为 LocalDateTime，再经 {@link EsDocumentMapper} 格式化为 ES 期望格式。</p>
 */
@Slf4j
@Service
@ConditionalOnProperty(name = "audit.search.engine", havingValue = "elasticsearch")
@RequiredArgsConstructor
public class ArchiveReplayService {

    private static final ObjectMapper JSON = new ObjectMapper()
            .registerModule(new JavaTimeModule())
            .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);

    private final LogArchiveManifestMapper manifestMapper;
    private final LifecycleStorageProperties storageProperties;

    /** 回灌统计 */
    public static final class ReplayStats {
        /** 成功读取并校验通过的归档数 */
        public int archivesScanned;
        /** 因路径越界/文件损坏/哈希不匹配跳过的归档数 */
        public int archivesSkipped;
        /** 成功还原的日志条数 */
        public long records;
        /** 所有归档中出现过的最大主键 id（用于与 MySQL 回灌切分，避免重叠） */
        public long maxId;
    }

    /**
     * 遍历全部未清理归档，按日期升序流式回灌。
     *
     * @param batchSize 每批回调条数
     * @param sink      批次消费者（由调用方 bulk 写入 ES），抛异常会中断整个回灌
     * @return 回灌统计
     */
    public ReplayStats replayAll(int batchSize, Consumer<List<AuditLog>> sink) throws IOException {
        ReplayStats stats = new ReplayStats();
        List<LogArchiveManifest> manifests = manifestMapper.selectActiveOrderByPartitionDate();
        if (manifests == null || manifests.isEmpty()) {
            log.info("[归档回灌] 无未清理归档，跳过");
            return stats;
        }
        int size = Math.max(1, batchSize);
        List<AuditLog> batch = new ArrayList<>(size);
        for (LogArchiveManifest manifest : manifests) {
            if (!replayOne(manifest, size, batch, sink, stats)) {
                stats.archivesSkipped++;
            }
        }
        if (!batch.isEmpty()) {
            sink.accept(batch);
        }
        log.info("[归档回灌] 完成：扫描 {} 个归档，跳过 {} 个，还原 {} 条，覆盖最大 id={}",
                stats.archivesScanned, stats.archivesSkipped, stats.records, stats.maxId);
        return stats;
    }

    /** 回灌单个归档；返回 false 表示该归档被跳过 */
    private boolean replayOne(LogArchiveManifest manifest, int batchSize, List<AuditLog> batch,
                              Consumer<List<AuditLog>> sink, ReplayStats stats) {
        String archiveId = manifest.getArchiveId();
        Path file;
        try {
            file = storageProperties.requireStorageFile(manifest.getFilePath());
        } catch (IllegalArgumentException e) {
            log.warn("[归档回灌] 归档 {} 路径越界或非法，跳过：{}", archiveId, e.getMessage());
            return false;
        }
        if (!java.nio.file.Files.isRegularFile(file)) {
            log.warn("[归档回灌] 归档 {} 文件不存在，跳过：{}", archiveId, file);
            return false;
        }
        // 完整性校验：文件 SHA-256 + 哈希链，损坏/篡改归档不进新索引
        try {
            String actual = HashChain.sha256(file);
            boolean checksumOk = actual != null && actual.equals(manifest.getChecksum());
            boolean chainOk = HashChain.chain(manifest.getPrevHash(), manifest.getChecksum(),
                    manifest.getArchiveId()).equals(manifest.getChainHash());
            if (!checksumOk || !chainOk) {
                log.warn("[归档回灌] 归档 {} 校验失败（checksumOk={}, chainOk={}），跳过",
                        archiveId, checksumOk, chainOk);
                return false;
            }
        } catch (IOException e) {
            log.warn("[归档回灌] 归档 {} 校验读取失败，跳过：{}", archiveId, e.getMessage());
            return false;
        }

        try (InputStream in = GzipCodec.open(file);
             BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (line.isBlank()) {
                    continue;
                }
                AuditLog logEntry = fromArchiveLine(line, archiveId);
                if (logEntry == null) {
                    continue;
                }
                stats.records++;
                if (logEntry.getId() != null && logEntry.getId() > stats.maxId) {
                    stats.maxId = logEntry.getId();
                }
                batch.add(logEntry);
                if (batch.size() >= batchSize) {
                    sink.accept(batch);
                    batch.clear();
                }
            }
        } catch (IOException e) {
            throw new IllegalStateException("归档 " + archiveId + " 解压读取失败，回灌中断", e);
        }
        stats.archivesScanned++;
        return true;
    }

    /** 单行归档 NDJSON → AuditLog；损坏行返回 null 并告警（不中断整批） */
    private AuditLog fromArchiveLine(String line, String archiveId) {
        try {
            @SuppressWarnings("unchecked")
            Map<String, Object> row = JSON.readValue(line, Map.class);
            return JSON.convertValue(row, AuditLog.class);
        } catch (Exception e) {
            log.warn("[归档回灌] 归档 {} 中有行反序列化失败，跳过：{}", archiveId, e.getMessage());
            return null;
        }
    }
}
