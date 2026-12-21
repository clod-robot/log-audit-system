package com.audit.storage.lifecycle;

import com.audit.concurrent.ThreadPoolManager;
import com.audit.common.PageResult;
import com.audit.entity.AuditLog;
import com.audit.entity.LogArchiveManifest;
import com.audit.mapper.LogArchiveManifestMapper;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.io.BufferedOutputStream;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.locks.ReentrantLock;
import java.util.zip.GZIPOutputStream;

/**
 * 【流水线 + 并行分片】日志归档服务
 *
 * <p>按天归档：分批读取 MySQL → 多线程并行序列化 → 单线程顺序写入 GZIP → 对落盘文件计算 SHA-256
 * → 原子落盘 → 写入哈希链清单。归档完成前不删除任何原始数据，保证可回滚。</p>
 *
 * <p>性能：批量读取避免大结果集；并行序列化利用多核；GZIP 流式压缩避免整日数据驻留内存。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class ArchiveService {

    private static final DateTimeFormatter BASIC_DATE = DateTimeFormatter.BASIC_ISO_DATE;
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final int IO_BUFFER = 128 * 1024;

    private final LogArchiveManifestMapper manifestMapper;
    private final LifecycleStorageProperties properties;
    private final CapacityService capacityService;
    private final ThreadPoolManager threadPoolManager;
    private final ReentrantLock archiveLock = new ReentrantLock();

    private record EncodedChunk(byte[] data, long count, long rawBytes) {
    }

    /**
     * 归档指定日期
     *
     * @return 归档结果摘要；重复归档返回 SKIPPED，空数据返回 EMPTY
     */
    public Map<String, Object> archive(LocalDate day) {
        if (day == null) {
            day = LocalDate.now().minusDays(1);
        }
        if (!archiveLock.tryLock()) {
            return summary("BUSY", null, "已有归档任务执行中");
        }
        try {
            LogArchiveManifest existing = manifestMapper.selectByPartitionDateActive(day);
            if (existing != null) {
                return summary("SKIPPED", existing.getArchiveId(), "该日期已归档");
            }
            return doArchive(day);
        } catch (Exception e) {
            log.error("归档 {} 失败", day, e);
            return summary("FAILED", null, e.getMessage());
        } finally {
            archiveLock.unlock();
        }
    }

    private Map<String, Object> doArchive(LocalDate day) throws IOException {
        Path root = capacityService.resolveWriteRoot();
        String archiveId = nextArchiveId(day);
        Path dir = root.resolve(String.format("%04d/%02d/%02d",
                day.getYear(), day.getMonthValue(), day.getDayOfMonth()));
        Files.createDirectories(dir);
        Path target = dir.resolve("audit-" + day.format(BASIC_DATE) + ".log.gz");
        Path temp = Files.createTempFile(dir, "audit-", ".tmp");

        long recordCount = 0;
        long rawBytes = 0;
        long lastId = 0;
        int parallel = Math.max(1, properties.getParallelChunks());
        Deque<CompletableFuture<EncodedChunk>> inflight = new ArrayDeque<>();

        try {
            try (OutputStream fileOut = new BufferedOutputStream(Files.newOutputStream(temp), IO_BUFFER);
                 GZIPOutputStream gzip = new GZIPOutputStream(fileOut, IO_BUFFER)) {
                while (true) {
                    List<AuditLog> batch = loadBatch(day, lastId, properties.getBatchSize());
                    if (batch.isEmpty()) {
                        break;
                    }
                    lastId = batch.get(batch.size() - 1).getId();
                    inflight.addLast(CompletableFuture.supplyAsync(
                            () -> encode(batch), threadPoolManager.getCompressPool()));
                    while (inflight.size() >= parallel) {
                        EncodedChunk chunk = join(inflight.pollFirst());
                        gzip.write(chunk.data());
                        recordCount += chunk.count();
                        rawBytes += chunk.rawBytes();
                    }
                }
                while (!inflight.isEmpty()) {
                    EncodedChunk chunk = join(inflight.pollFirst());
                    gzip.write(chunk.data());
                    recordCount += chunk.count();
                    rawBytes += chunk.rawBytes();
                }
            }
            if (recordCount == 0) {
                Files.deleteIfExists(temp);
                return summary("EMPTY", null, "当日无日志");
            }
            try {
                Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING,
                        StandardCopyOption.ATOMIC_MOVE);
            } catch (java.nio.file.AtomicMoveNotSupportedException e) {
                // 部分 Windows/NFS 文件系统不支持原子移动，退化为覆盖移动
                Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING);
            }
        } catch (IOException | RuntimeException e) {
            Files.deleteIfExists(temp);
            throw e;
        }

        long compressedBytes = Files.size(target);
        // 校验和必须对应实际落盘的压缩文件：此前 digest 统计的是 gzip 输入，
        // 而 verify()/备份校验的是 gzip 输出，导致所有归档恒判为损坏。
        String checksum = HashChain.sha256(target);
        String prevHash = latestChainHash();
        String chainHash = HashChain.chain(prevHash, checksum, archiveId);

        LogArchiveManifest manifest = new LogArchiveManifest();
        manifest.setArchiveId(archiveId);
        manifest.setPartitionDate(day);
        manifest.setFileName(target.getFileName().toString());
        manifest.setFilePath(target.toAbsolutePath().toString());
        manifest.setRecordCount(recordCount);
        manifest.setRawBytes(rawBytes);
        manifest.setCompressedBytes(compressedBytes);
        manifest.setChecksum(checksum);
        manifest.setPrevHash(prevHash);
        manifest.setChainHash(chainHash);
        manifest.setCompression("gzip");
        manifest.setStorageVolume(root.toString());
        manifest.setStatus("SEALED");
        manifest.setBackupStatus("NONE");
        manifestMapper.insert(manifest);

        Map<String, Object> result = summary("SEALED", archiveId, "归档完成");
        result.put("filePath", target.toAbsolutePath().toString());
        result.put("recordCount", recordCount);
        result.put("rawBytes", rawBytes);
        result.put("compressedBytes", compressedBytes);
        result.put("compressionRatio", rawBytes == 0 ? 0
                : Math.round(compressedBytes * 10000.0 / rawBytes) / 100.0);
        result.put("checksum", checksum);
        result.put("prevHash", prevHash);
        result.put("chainHash", chainHash);
        result.put("storageVolume", root.toString());
        log.info("归档完成 {} -> {}，{} 条，{} -> {} 字节", archiveId, target, recordCount,
                rawBytes, compressedBytes);
        return result;
    }

    /** 校验单个归档：文件 SHA-256 + 哈希链 */
    public Map<String, Object> verify(String archiveId) {
        LogArchiveManifest manifest = findByArchiveId(archiveId);
        if (manifest == null) {
            return summary("NOT_FOUND", archiveId, "归档不存在");
        }
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("archiveId", archiveId);
        if ("PURGED".equals(manifest.getStatus())) {
            result.put("status", "PURGED");
            result.put("valid", false);
            result.put("reason", "归档已按留存策略清理");
            return result;
        }
        Path file;
        try {
            // 路径必须位于已配置的归档存储卷内，防止清单被篡改后读取任意本地文件
            file = properties.requireStorageFile(manifest.getFilePath());
        } catch (IllegalArgumentException e) {
            result.put("status", "INVALID_PATH");
            result.put("valid", false);
            result.put("reason", e.getMessage());
            result.put("filePath", manifest.getFilePath());
            return result;
        }
        boolean fileExists = Files.isRegularFile(file);
        String actualChecksum = null;
        try {
            if (fileExists) {
                actualChecksum = HashChain.sha256(file);
            }
        } catch (IOException e) {
            log.warn("读取归档文件失败 {}", file, e);
        }
        boolean checksumOk = actualChecksum != null && actualChecksum.equals(manifest.getChecksum());
        boolean chainOk = HashChain.chain(manifest.getPrevHash(), manifest.getChecksum(),
                manifest.getArchiveId()).equals(manifest.getChainHash());
        String status = checksumOk && chainOk ? "VERIFIED" : "CORRUPTED";
        manifest.setStatus(status);
        manifestMapper.updateById(manifest);

        result.put("status", status);
        result.put("valid", checksumOk && chainOk);
        result.put("fileExists", fileExists);
        result.put("expectedChecksum", manifest.getChecksum());
        result.put("actualChecksum", actualChecksum);
        result.put("checksumOk", checksumOk);
        result.put("chainOk", chainOk);
        result.put("filePath", manifest.getFilePath());
        return result;
    }

    /** 单个分区校验结果 */
    private record VerifyPartition(int valid, int invalid, List<Map<String, Object>> details) {
    }

    /**
     * 全量校验：SHA-256 是 I/O 密集操作，按分区并行（并行度受 compress 池与配置约束），
     * 相比原实现逐个文件串行哈希，能显著缩短每日留存校验耗时。
     */
    public Map<String, Object> verifyAll() {
        List<LogArchiveManifest> all = manifestMapper.selectAllActiveOrderById();
        if (all.isEmpty()) {
            Map<String, Object> empty = new LinkedHashMap<>();
            empty.put("checked", 0);
            empty.put("valid", 0);
            empty.put("invalid", 0);
            empty.put("invalidDetails", List.of());
            return empty;
        }
        int parallel = Math.max(1, Math.min(properties.getParallelChunks(), all.size()));
        int chunk = (all.size() + parallel - 1) / parallel;
        List<CompletableFuture<VerifyPartition>> futures = new ArrayList<>(parallel);
        for (int from = 0; from < all.size(); from += chunk) {
            List<LogArchiveManifest> part = all.subList(from, Math.min(from + chunk, all.size()));
            futures.add(CompletableFuture.supplyAsync(() -> {
                int valid = 0;
                int invalid = 0;
                List<Map<String, Object>> details = new ArrayList<>();
                for (LogArchiveManifest manifest : part) {
                    Map<String, Object> one = verify(manifest.getArchiveId());
                    if (Boolean.TRUE.equals(one.get("valid"))) {
                        valid++;
                    } else {
                        invalid++;
                        details.add(one);
                    }
                }
                return new VerifyPartition(valid, invalid, details);
            }, threadPoolManager.getCompressPool()));
        }
        int valid = 0;
        int invalid = 0;
        List<Map<String, Object>> details = new ArrayList<>();
        for (CompletableFuture<VerifyPartition> future : futures) {
            VerifyPartition p = joinPartition(future);
            valid += p.valid();
            invalid += p.invalid();
            details.addAll(p.details());
        }
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("checked", all.size());
        result.put("valid", valid);
        result.put("invalid", invalid);
        result.put("invalidDetails", details);
        return result;
    }

    private static VerifyPartition joinPartition(CompletableFuture<VerifyPartition> future) {
        try {
            return future.join();
        } catch (CompletionException e) {
            Throwable cause = e.getCause() == null ? e : e.getCause();
            throw new IllegalStateException("并行校验失败: " + cause.getMessage(), cause);
        }
    }

    /** 归档汇总：数量、体积、压缩比 */
    public Map<String, Object> stats() {
        List<LogArchiveManifest> all = manifestMapper.selectAllOrderById();
        Map<String, Integer> byStatus = new LinkedHashMap<>();
        long records = 0;
        long rawBytes = 0;
        long compressedBytes = 0;
        for (LogArchiveManifest manifest : all) {
            byStatus.merge(manifest.getStatus() == null ? "UNKNOWN" : manifest.getStatus(), 1, Integer::sum);
            records += manifest.getRecordCount() == null ? 0 : manifest.getRecordCount();
            rawBytes += manifest.getRawBytes() == null ? 0 : manifest.getRawBytes();
            if (!"PURGED".equals(manifest.getStatus())) {
                compressedBytes += manifest.getCompressedBytes() == null ? 0 : manifest.getCompressedBytes();
            }
        }
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("archives", all.size());
        result.put("byStatus", byStatus);
        result.put("records", records);
        result.put("rawBytes", rawBytes);
        result.put("compressedBytes", compressedBytes);
        result.put("compressionRatio", rawBytes == 0 ? 0
                : Math.round(compressedBytes * 10000.0 / rawBytes) / 100.0);
        return result;
    }

    /** 分页查询清单 */
    public PageResult<LogArchiveManifest> page(int page, int size, String status) {
        long safePage = Math.max(1, page);
        long safeSize = Math.min(200, Math.max(1, size));
        long offset = Math.max(0, (safePage - 1) * safeSize);
        String st = status == null || status.isBlank() ? null : status;
        long total = manifestMapper.countSearch(st);
        List<LogArchiveManifest> records = total == 0
                ? List.of()
                : manifestMapper.searchPage(st, offset, safeSize);
        return PageResult.of(records, total, safePage, safeSize);
    }

    /** 解压读取归档内容（用于取证/恢复验证，最多返回 limit 条） */
    public List<Map<String, Object>> restore(String archiveId, int limit) throws IOException {
        LogArchiveManifest manifest = findByArchiveId(archiveId);
        if (manifest == null) {
            throw new IllegalArgumentException("归档不存在: " + archiveId);
        }
        Path file = properties.requireStorageFile(manifest.getFilePath());
        List<Map<String, Object>> rows = new ArrayList<>();
        int max = Math.min(5000, Math.max(1, limit));
        try (InputStream in = GzipCodec.open(file);
             BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
            String line;
            while (rows.size() < max && (line = reader.readLine()) != null) {
                if (line.isBlank()) {
                    continue;
                }
                @SuppressWarnings("unchecked")
                Map<String, Object> row = JSON.readValue(line, Map.class);
                rows.add(row);
            }
        }
        return rows;
    }

    public LogArchiveManifest findByArchiveId(String archiveId) {
        if (archiveId == null || archiveId.isBlank()) {
            return null;
        }
        return manifestMapper.selectByArchiveId(archiveId);
    }

    private List<AuditLog> loadBatch(LocalDate day, long lastId, int batchSize) {
        LocalDateTime start = day.atStartOfDay();
        LocalDateTime end = day.plusDays(1).atStartOfDay();
        int limit = Math.max(100, Math.min(50000, batchSize));
        return manifestMapper.selectAuditLogBatch(start, end, lastId, limit);
    }

    private EncodedChunk encode(List<AuditLog> batch) {
        StringBuilder sb = new StringBuilder(batch.size() * 512);
        long rawBytes = 0;
        long encoded = 0;
        for (AuditLog item : batch) {
            try {
                String line = JSON.writeValueAsString(toArchiveMap(item));
                rawBytes += line.getBytes(StandardCharsets.UTF_8).length;
                sb.append(line).append('\n');
                encoded++;
            } catch (Exception e) {
                log.warn("日志 {} 序列化失败，已跳过: {}", item.getId(), e.getMessage());
            }
        }
        return new EncodedChunk(sb.toString().getBytes(StandardCharsets.UTF_8), encoded, rawBytes);
    }

    private static EncodedChunk join(CompletableFuture<EncodedChunk> future) {
        try {
            return future.join();
        } catch (CompletionException e) {
            Throwable cause = e.getCause() == null ? e : e.getCause();
            throw new IllegalStateException("并行归档分片失败: " + cause.getMessage(), cause);
        }
    }

    /** 归档行结构：只保留取证与检索需要的字段，降低归档体积 */
    private static Map<String, Object> toArchiveMap(AuditLog log) {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("id", log.getId());
        // 归档 NDJSON 补 eventId：ES 重建/回灌时用它作 _id 与在线写入保持一致（幂等）。
        // 历史归档无此字段，回灌服务按主键 id 兜底，向后兼容。
        map.put("eventId", log.getEventId());
        map.put("logTime", log.getLogTime() == null ? null : log.getLogTime().toString());
        map.put("logType", log.getLogType());
        map.put("eventName", log.getEventName());
        map.put("eventCategory", log.getEventCategory());
        map.put("sourceIp", log.getSourceIp());
        map.put("destIp", log.getDestIp());
        map.put("sourcePort", log.getSourcePort());
        map.put("destPort", log.getDestPort());
        map.put("protocol", log.getProtocol());
        map.put("userName", log.getUserName());
        map.put("hostName", log.getHostName());
        map.put("rawMessage", log.getRawMessage());
        map.put("threatLevel", log.getThreatLevel());
        map.put("riskScore", log.getRiskScore());
        map.put("vendor", log.getVendor());
        map.put("product", log.getProduct());
        map.put("geoCountry", log.getGeoCountry());
        map.put("geoCity", log.getGeoCity());
        map.put("parseStatus", log.getParseStatus());
        map.put("parserName", log.getParserName());
        map.put("watermark", log.getWatermark());
        map.put("extraJson", log.getExtraJson());
        return map;
    }

    private String nextArchiveId(LocalDate day) {
        long count = manifestMapper.countByPartitionDate(day);
        long sequence = count + 1;
        return "ARC-" + day.format(BASIC_DATE) + "-" + String.format("%03d", sequence);
    }

    private String latestChainHash() {
        String latest = manifestMapper.selectLatestChainHash();
        return latest == null ? HashChain.GENESIS : latest;
    }

    private static Map<String, Object> summary(String status, String archiveId, String message) {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("status", status);
        result.put("archiveId", archiveId);
        result.put("message", message);
        return result;
    }
}
