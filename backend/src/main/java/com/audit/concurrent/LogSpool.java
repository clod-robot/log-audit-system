package com.audit.concurrent;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.extern.slf4j.Slf4j;

import java.io.BufferedOutputStream;
import java.io.BufferedReader;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * 【可靠性 REL-01】本地磁盘 WAL 风格 spool
 *
 * <p>持久化失败/停机时把未能落库的记录追加写入本地 spool 文件（每行一条 JSON），
 * 启动后由 {@link BatchFlushWorker} 后台回放到持久化层，成功后删除文件。
 *
 * <ul>
 *   <li>单文件达到上限自动滚动，总容量超过上限时淘汰最旧文件并计入 {@code logs.lost}；</li>
 *   <li>写入仅在失败/停机路径发生，按批追加 + flush/sync，正常路径零开销；</li>
 *   <li>回放语义为「至少一次」：若某批持久化结果未知（超时/部分成功/进程崩溃），
 *       该批记录可能被重复回放，下游需按记录唯一键（如 fingerprint/eventId）保证幂等。</li>
 * </ul>
 */
@Slf4j
public class LogSpool {

    private static final String PREFIX = "spool-";
    private static final String SUFFIX = ".log";
    private static final TypeReference<Map<String, Object>> MAP_TYPE = new TypeReference<>() {};

    private final Path dir;
    private final long maxFileBytes;
    private final long maxTotalBytes;
    private final ObjectMapper mapper;

    private final AtomicLong pendingRecords = new AtomicLong();
    private final AtomicLong spooledRecords = new AtomicLong();
    private final AtomicLong recoveredRecords = new AtomicLong();
    private final AtomicLong lostRecords = new AtomicLong();

    private Path currentFile;
    private long currentSize;
    private long totalBytes;
    private long fileSeq;
    private boolean closed;

    public LogSpool(Path dir, long maxFileBytes, long maxTotalBytes) {
        this.dir = dir.toAbsolutePath().normalize();
        long total = maxTotalBytes > 0 ? maxTotalBytes : 512L * 1024 * 1024;
        long file = maxFileBytes > 0 ? maxFileBytes : 64L * 1024 * 1024;
        this.maxTotalBytes = total;
        // 单文件上限不得超过总上限，保证淘汰逻辑可把占用压回上限内
        this.maxFileBytes = Math.min(file, total);
        this.mapper = new ObjectMapper();
        this.mapper.findAndRegisterModules();
        initFromDisk();
    }

    private synchronized void initFromDisk() {
        if (!Files.isDirectory(dir)) {
            return;
        }
        cleanupTmpFiles();
        long seq = 0;
        long bytes = 0;
        long records = 0;
        for (Path f : listFiles()) {
            try {
                bytes += Files.size(f);
                records += countRecords(f);
                seq = Math.max(seq, parseSeq(f));
            } catch (IOException e) {
                log.warn("扫描 spool 文件失败 {}: {}", f.getFileName(), e.getMessage());
            }
        }
        this.fileSeq = seq;
        this.totalBytes = bytes;
        this.pendingRecords.set(records);
        if (records > 0) {
            log.info("发现待回放 spool 文件: {} 条记录, {} 字节, 目录 {}", records, bytes, dir);
        }
    }

    /**
     * 追加写入一批记录（WAL 每行一条 JSON）。写入失败会尽量保留已写记录，
     * 无法写入的记录计入 lost 计数，不会抛出 IOException。
     *
     * @return 实际写入文件的行数
     */
    public synchronized int appendAll(List<Map<String, Object>> records) {
        if (records == null || records.isEmpty()) {
            return 0;
        }
        if (closed) {
            throw new IllegalStateException("LogSpool 已关闭");
        }
        ensureDir();
        int written = 0;
        int lost = 0;
        boolean ioFailed = false;
        FileOutputStream out = null;
        try {
            for (int i = 0; i < records.size(); i++) {
                Map<String, Object> record = records.get(i);
                if (record == null) {
                    continue;
                }
                byte[] line;
                try {
                    line = mapper.writeValueAsBytes(record);
                } catch (Exception e) {
                    lost++;
                    log.error("spool 序列化失败，丢弃 1 条记录: {}", e.getMessage());
                    continue;
                }
                if (ioFailed) {
                    lost++;
                    continue;
                }
                try {
                    if (currentSize > 0 && currentSize + line.length + 1L > maxFileBytes) {
                        if (out != null) {
                            out.flush();
                            out.getFD().sync();
                            closeQuietly(out);
                            out = null;
                        }
                        currentFile = null;
                        currentSize = 0;
                    }
                    if (out == null) {
                        if (currentFile == null) {
                            openNewFile();
                        }
                        out = new FileOutputStream(currentFile.toFile(), true);
                    }
                    out.write(line);
                    out.write('\n');
                    currentSize += line.length + 1L;
                    totalBytes += line.length + 1L;
                    written++;
                } catch (IOException e) {
                    log.error("写入 spool 文件失败: {}", e.getMessage(), e);
                    closeQuietly(out);
                    out = null;
                    currentFile = null;
                    currentSize = 0;
                    lost++;
                    ioFailed = true;
                }
            }
            if (out != null) {
                try {
                    out.flush();
                    out.getFD().sync();
                } catch (IOException e) {
                    log.error("spool 刷盘失败: {}", e.getMessage(), e);
                }
            }
        } finally {
            closeQuietly(out);
        }
        if (written > 0) {
            spooledRecords.addAndGet(written);
            pendingRecords.addAndGet(written);
        }
        if (lost > 0) {
            lostRecords.addAndGet(lost);
        }
        enforceCapacity();
        return written;
    }

    /**
     * 把磁盘上已有 spool 文件按批回放到持久化层。
     * 全部成功的文件被删除；失败/部分失败的批次保留在文件中等待下次重试。
     *
     * @param persister 持久化实现
     * @param batchSize 单批回放条数
     * @return 本次成功回放的记录数
     */
    public int replay(BatchFlushWorker.BatchPersister persister, int batchSize) {
        if (persister == null) {
            return 0;
        }
        int bs = batchSize > 0 ? batchSize : 500;
        // 先封存当前活跃文件，保证回放期间文件不再被追加写（新写入会落到新文件）
        sealActiveFile();
        List<Path> files = listFiles();
        if (files.isEmpty()) {
            return 0;
        }
        int totalRecovered = 0;
        for (Path file : files) {
            if (closed) {
                break;
            }
            ReadResult rr = readRecords(file);
            if (rr.readError) {
                log.warn("spool 文件 {} 读取失败，保留等待重试", file.getFileName());
                continue;
            }
            if (rr.corrupt > 0) {
                lostRecords.addAndGet(rr.corrupt);
                log.error("spool 文件 {} 发现 {} 行损坏记录，已跳过", file.getFileName(), rr.corrupt);
            }
            List<Map<String, Object>> records = rr.records;
            if (records.isEmpty()) {
                deleteSpoolFile(file);
                continue;
            }
            int idx = 0;
            boolean failed = false;
            while (idx < records.size()) {
                int end = Math.min(idx + bs, records.size());
                List<Map<String, Object>> batch = new ArrayList<>(records.subList(idx, end));
                List<Map<String, Object>> failedRecords;
                try {
                    failedRecords = persister.persist(batch);
                } catch (Exception e) {
                    log.warn("spool 回放失败，保留剩余 {} 条等待重试 ({}): {}",
                            records.size() - idx, file.getFileName(), e.getMessage());
                    failed = true;
                    // 已回放部分或存在损坏行时才重写；否则保留原文件避免无谓 IO
                    if (idx > 0 || rr.corrupt > 0) {
                        rewriteFile(file, new ArrayList<>(records.subList(idx, records.size())));
                    }
                    break;
                }
                if (failedRecords == null || failedRecords.isEmpty()) {
                    int n = end - idx;
                    recoveredRecords.addAndGet(n);
                    totalRecovered += n;
                    idx = end;
                } else {
                    int success = Math.max(0, (end - idx) - failedRecords.size());
                    if (success > 0) {
                        recoveredRecords.addAndGet(success);
                        totalRecovered += success;
                    }
                    log.warn("spool 回放部分失败: 成功 {} 条, 失败 {} 条，保留文件 {}",
                            success, failedRecords.size(), file.getFileName());
                    List<Map<String, Object>> remaining = new ArrayList<>(failedRecords);
                    if (end < records.size()) {
                        remaining.addAll(records.subList(end, records.size()));
                    }
                    rewriteFile(file, remaining);
                    failed = true;
                    break;
                }
            }
            if (!failed) {
                deleteSpoolFile(file);
            }
        }
        recomputePending();
        return totalRecovered;
    }

    /** 是否仍有待回放的 spool 文件 */
    public boolean hasPendingFiles() {
        return !listFiles().isEmpty();
    }

    public synchronized void close() {
        closed = true;
        currentFile = null;
        currentSize = 0;
    }

    public long getPendingRecords() {
        return pendingRecords.get();
    }

    public long getSpooledRecords() {
        return spooledRecords.get();
    }

    public long getRecoveredRecords() {
        return recoveredRecords.get();
    }

    public long getLostRecords() {
        return lostRecords.get();
    }

    public void addLost(long count) {
        if (count > 0) {
            lostRecords.addAndGet(count);
        }
    }

    public Path getDir() {
        return dir;
    }

    // ------------------------------------------------------------------ 内部实现

    private void ensureDir() {
        if (!Files.isDirectory(dir)) {
            try {
                Files.createDirectories(dir);
            } catch (IOException e) {
                throw new UncheckedIOException("创建 spool 目录失败: " + dir, e);
            }
        }
    }

    private synchronized void sealActiveFile() {
        // 文件流按批开关，封存只需切换到新文件（下次写入落到新文件）
        currentFile = null;
        currentSize = 0;
    }

    private static void closeQuietly(FileOutputStream out) {
        if (out != null) {
            try {
                out.close();
            } catch (IOException ignore) {
                // ignore
            }
        }
    }

    private void openNewFile() throws IOException {
        Path path;
        do {
            fileSeq++;
            path = dir.resolve(String.format("%s%012d%s", PREFIX, fileSeq, SUFFIX));
        } while (Files.exists(path));
        currentFile = path;
        currentSize = 0;
    }

    private void enforceCapacity() {
        if (totalBytes <= maxTotalBytes) {
            return;
        }
        for (Path f : listFiles()) {
            if (totalBytes <= maxTotalBytes) {
                break;
            }
            try {
                long size = Files.size(f);
                int records = countRecords(f);
                if (f.equals(currentFile)) {
                    currentFile = null;
                    currentSize = 0;
                }
                Files.deleteIfExists(f);
                totalBytes = Math.max(0, totalBytes - size);
                pendingRecords.updateAndGet(v -> Math.max(0, v - records));
                if (records > 0) {
                    lostRecords.addAndGet(records);
                }
                log.error("spool 超出容量上限({} 字节)，淘汰最旧文件 {}（{} 条记录），累计丢失 {} 条",
                        maxTotalBytes, f.getFileName(), records, lostRecords.get());
            } catch (IOException e) {
                log.warn("淘汰 spool 文件失败 {}: {}", f.getFileName(), e.getMessage());
            }
        }
    }

    private synchronized void deleteSpoolFile(Path file) {
        try {
            long size = Files.exists(file) ? Files.size(file) : 0;
            if (Files.deleteIfExists(file)) {
                totalBytes = Math.max(0, totalBytes - size);
            }
        } catch (IOException e) {
            log.warn("删除已回放 spool 文件失败 {}: {}", file.getFileName(), e.getMessage());
        }
    }

    private synchronized void rewriteFile(Path file, List<Map<String, Object>> remaining) {
        try {
            if (remaining == null || remaining.isEmpty()) {
                deleteSpoolFile(file);
                return;
            }
            ensureDir();
            long oldSize = Files.exists(file) ? Files.size(file) : 0;
            Path tmp = dir.resolve(file.getFileName().toString() + ".tmp");
            try (BufferedOutputStream bos = new BufferedOutputStream(
                    Files.newOutputStream(tmp, StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.WRITE))) {
                for (Map<String, Object> r : remaining) {
                    bos.write(mapper.writeValueAsBytes(r));
                    bos.write('\n');
                }
                bos.flush();
            }
            try {
                Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING);
            }
            long newSize = Files.size(file);
            totalBytes = Math.max(0, totalBytes + (newSize - oldSize));
        } catch (Exception e) {
            log.error("重写 spool 文件失败 {}: {}", file.getFileName(), e.getMessage());
        }
    }

    private synchronized void recomputePending() {
        long records = 0;
        long bytes = 0;
        for (Path f : listFiles()) {
            try {
                records += countRecords(f);
                bytes += Files.size(f);
            } catch (IOException e) {
                log.warn("统计 spool 文件失败 {}: {}", f.getFileName(), e.getMessage());
            }
        }
        pendingRecords.set(records);
        totalBytes = bytes;
    }

    private List<Path> listFiles() {
        if (!Files.isDirectory(dir)) {
            return List.of();
        }
        try (Stream<Path> stream = Files.list(dir)) {
            return stream
                    .filter(Files::isRegularFile)
                    .filter(p -> {
                        String name = p.getFileName().toString();
                        return name.startsWith(PREFIX) && name.endsWith(SUFFIX);
                    })
                    .sorted(Comparator.comparing(p -> p.getFileName().toString()))
                    .collect(Collectors.toList());
        } catch (IOException e) {
            log.warn("列出 spool 目录失败 {}: {}", dir, e.getMessage());
            return List.of();
        }
    }

    private void cleanupTmpFiles() {
        try (Stream<Path> stream = Files.list(dir)) {
            stream.filter(Files::isRegularFile)
                    .filter(p -> p.getFileName().toString().endsWith(".tmp"))
                    .forEach(p -> {
                        try {
                            Files.deleteIfExists(p);
                        } catch (IOException ignore) {
                            // ignore
                        }
                    });
        } catch (IOException ignore) {
            // ignore
        }
    }

    private long parseSeq(Path file) {
        String name = file.getFileName().toString();
        try {
            return Long.parseLong(name.substring(PREFIX.length(), name.length() - SUFFIX.length()));
        } catch (RuntimeException e) {
            return 0;
        }
    }

    private int countRecords(Path file) throws IOException {
        int count = 0;
        try (BufferedReader reader = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (!line.isBlank()) {
                    count++;
                }
            }
        }
        return count;
    }

    private ReadResult readRecords(Path file) {
        List<Map<String, Object>> records = new ArrayList<>();
        int corrupt = 0;
        try (BufferedReader reader = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (line.isBlank()) {
                    continue;
                }
                try {
                    Map<String, Object> map = mapper.readValue(line, MAP_TYPE);
                    if (map != null) {
                        records.add(map);
                    } else {
                        corrupt++;
                    }
                } catch (Exception e) {
                    corrupt++;
                }
            }
        } catch (IOException e) {
            log.error("读取 spool 文件失败 {}: {}", file.getFileName(), e.getMessage());
            return new ReadResult(List.of(), corrupt, true);
        }
        return new ReadResult(records, corrupt, false);
    }

    private record ReadResult(List<Map<String, Object>> records, int corrupt, boolean readError) {
    }
}
