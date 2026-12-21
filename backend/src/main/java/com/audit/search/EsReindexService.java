package com.audit.search;

import com.audit.entity.AuditLog;
import com.audit.mapper.AuditLogMapper;
import jakarta.annotation.PreDestroy;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.elasticsearch.client.Request;
import org.elasticsearch.client.Response;
import org.elasticsearch.client.RestClient;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Service;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * 版本B：ES 索引蓝绿重建 / 分词器切换服务。
 *
 * <p>流程（全程异步，不阻塞在线检索与写入）：</p>
 * <ol>
 *   <li>确保目标分词器可用（IK 需已安装 analysis-ik 插件）；</li>
 *   <li>创建新物理索引（{@code {alias}-{analyzer}-{时间戳}}），映射按目标分词器生成，
 *       灌入期间关闭 refresh 提升写入吞吐；</li>
 *   <li>主键游标从 MySQL 全量回灌（MySQL 是权威源），并多轮追平构建期间的新增日志；</li>
 *   <li>恢复 refresh 并强制 refresh，然后<b>原子切换别名</b>到新索引；</li>
 *   <li>切换后再次补齐边界增量（用 event_id 作 _id，重复写入幂等）；</li>
 *   <li>删除旧物理索引（旧版同名具体索引已在切换时处理）。</li>
 * </ol>
 *
 * <p>切换前线上检索/写入始终走旧索引；切换后走新索引；失败时若尚未切换则清理新索引。</p>
 */
@Slf4j
@Service
@ConditionalOnProperty(name = "audit.search.engine", havingValue = "elasticsearch")
@RequiredArgsConstructor
public class EsReindexService {

    private final AuditLogMapper auditLogMapper;
    private final EsDocumentMapper docMapper;
    private final EsIndexManager indexManager;
    private final RestClient restClient;
    private final SearchProperties props;
    private final ArchiveReplayService archiveReplayService;

    private final AtomicBoolean running = new AtomicBoolean(false);
    private final ExecutorService executor = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "es-rebuild");
        t.setDaemon(true);
        return t;
    });

    private volatile String phase = "IDLE";
    private volatile String message = "尚未执行重建";
    private volatile String lastResult = "never";
    private volatile long processed = 0;
    private volatile long lastId = 0;
    private volatile long catchupProcessed = 0;
    private volatile String targetIndex = null;
    private volatile String targetAnalyzer = null;
    private volatile String previousIndex = null;
    private volatile long startedAt = 0;
    private volatile long finishedAt = 0;
    private volatile long lastCount = -1;
    // 归档回灌统计（本次重建）
    private volatile long archiveRecords = 0;
    private volatile int archiveArchivesScanned = 0;
    private volatile int archiveArchivesSkipped = 0;

    @PreDestroy
    public void shutdown() {
        executor.shutdownNow();
    }

    /**
     * 异步发起重建并切换到指定分词器。返回目标物理索引名（任务已受理）。
     *
     * @throws IllegalArgumentException 分词器非法，或 IK 分词器但 ES 未安装插件
     * @throws IllegalStateException    已有重建任务在执行
     */
    public String startRebuild(String analyzerRaw) {
        EsAnalyzer target = EsAnalyzer.parse(analyzerRaw);
        if (!running.compareAndSet(false, true)) {
            throw new IllegalStateException("已有重建任务在执行中，请等待完成");
        }
        String alias = props.getEsIndex();
        String physical = EsIndexManager.newPhysicalIndexName(alias, target);
        try {
            if (target.requiresIkPlugin() && !indexManager.ikInstalled()) {
                throw new IllegalArgumentException("分词器 " + target.code()
                        + " 需要 ES 安装 analysis-ik 插件（版本须与 ES 一致），当前未检测到该插件");
            }
            this.phase = "QUEUED";
            this.message = "任务已提交，等待执行";
            this.lastResult = "running";
            this.processed = 0;
            this.lastId = 0;
            this.catchupProcessed = 0;
            this.archiveRecords = 0;
            this.archiveArchivesScanned = 0;
            this.archiveArchivesSkipped = 0;
            this.targetIndex = physical;
            this.targetAnalyzer = target.code();
            this.previousIndex = null;
            this.startedAt = System.currentTimeMillis();
            this.finishedAt = 0;
            executor.submit(() -> runRebuild(target, alias, physical));
            return physical;
        } catch (RuntimeException e) {
            running.set(false);
            if (e instanceof IllegalArgumentException) {
                throw e;
            }
            this.phase = "FAILED";
            this.lastResult = "failed: " + e.getMessage();
            this.message = "任务提交失败: " + e.getMessage();
            this.finishedAt = System.currentTimeMillis();
            throw new IllegalStateException("重建任务提交失败: " + e.getMessage(), e);
        }
    }

    private void runRebuild(EsAnalyzer target, String alias, String physical) {
        boolean switched = false;
        boolean switchAttempted = false;
        boolean legacyMigration = false;
        try {
            this.phase = "PREPARING";
            this.message = "准备建索引";
            String previous = indexManager.currentPhysicalIndex();
            this.previousIndex = previous;
            legacyMigration = alias.equals(previous);
            indexManager.createPhysicalIndex(physical, target, true);

            int batch = Math.max(100, props.getEsBulkSize());
            // 阶段 1：归档回灌历史（MySQL 短留期外的历史）。归档按 id 全部覆盖，
            // 返回其最大 id 作为 MySQL 补尾起点，两段按 id 切分、天然不重叠。
            long archiveMaxId = 0L;
            if (props.isEsReplayArchives()) {
                this.phase = "REPLAY_ARCHIVES";
                this.message = "归档回灌历史 -> " + physical;
                archiveMaxId = replayArchives(physical, batch);
            }

            // 阶段 2：MySQL 从归档最大 id 之后补尾（近期未归档 / 尚未归档的数据）
            this.phase = "BUILDING";
            this.message = "MySQL 补尾回灌 -> " + physical;
            // 抓取固定上界，避免高写入速率下“边写边扫”导致本阶段不收敛
            long cursor = drain(physical, archiveMaxId, currentMaxId(), batch, false);

            // 追平构建期间仍写入旧索引的增量（多轮直到稳定，最多 5 轮）
            this.phase = "CATCHUP";
            this.message = "追平构建期间的增量日志";
            int guard = 0;
            while (guard++ < 5) {
                long before = cursor;
                cursor = drain(physical, cursor, currentMaxId(), batch, true);
                if (cursor == before) {
                    break;
                }
            }

            this.phase = "SWITCHING";
            this.message = "恢复刷新并原子切换别名";
            indexManager.finishBulkIndex(physical);
            switchAttempted = true;
            indexManager.switchAlias(alias, physical);
            switched = true;

            // 切换瞬间可能有个别日志刚写入旧索引；线上写入现已指向新索引，这里按 MySQL 幂等补齐
            this.phase = "RECONCILING";
            this.message = "切换后补齐边界增量";
            int postGuard = 0;
            while (postGuard++ < 5) {
                long before = cursor;
                cursor = drain(alias, cursor, currentMaxId(), batch, true);
                if (cursor == before) {
                    break;
                }
            }
            indexManager.refresh(alias);

            // 旧版同名具体索引（previous == alias）已在切换时删除，不能对别名执行删除
            if (previous != null && !previous.equals(alias) && !previous.equals(physical)) {
                indexManager.deleteIndex(previous);
            }

            this.lastCount = this.processed;
            this.phase = "DONE";
            this.lastResult = "success";
            this.message = "重建完成：别名 " + alias + " 已指向 " + physical + "（分词器 " + target.code() + "）";
            this.finishedAt = System.currentTimeMillis();
            log.info("[ES重建] 完成：别名={}, 新索引={}, 分词器={}, 处理 {} 条（其中追平 {} 条），旧索引={}",
                    alias, physical, target.code(), this.processed, this.catchupProcessed, previous);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            this.lastResult = "cancelled";
            this.phase = "FAILED";
            this.message = "重建任务被中断";
            this.finishedAt = System.currentTimeMillis();
            cleanupOnFailure(switched, switchAttempted, legacyMigration, physical);
            log.warn("[ES重建] 被中断：{}", this.message);
        } catch (Throwable e) {
            this.lastResult = "failed: " + e.getMessage();
            this.phase = "FAILED";
            this.message = "重建失败: " + e.getMessage();
            this.finishedAt = System.currentTimeMillis();
            cleanupOnFailure(switched, switchAttempted, legacyMigration, physical);
            log.error("[ES重建] 失败: {}", e.getMessage(), e);
        } finally {
            running.set(false);
        }
    }

    /** 切换前失败清理半成品新索引；旧版迁移若已开始并删除旧索引则保留新索引避免数据不可用 */
    private void cleanupOnFailure(boolean switched, boolean switchAttempted, boolean legacyMigration, String physical) {
        if (switched) {
            return;
        }
        if (switchAttempted && legacyMigration) {
            log.warn("[ES重建] 旧版迁移切换中断，保留已构建的新索引 {} 供排查/重试（旧版同名索引可能已删除）", physical);
            return;
        }
        indexManager.deleteIndex(physical);
    }

    /**
     * 从 MySQL 主键游标批量回灌到指定索引（可以是物理索引或别名），直到达到固定上界 upperBound。
     * 返回最后一次处理的游标 id；用 event_id 作 _id，重复写入天然幂等。
     */
    private long drain(String target, long cursor, long upperBound, int batch, boolean countCatchup) throws Exception {
        while (cursor < upperBound) {
            if (Thread.currentThread().isInterrupted()) {
                throw new InterruptedException("重建任务被取消");
            }
            List<AuditLog> rows = auditLogMapper.scanAfter(cursor, batch);
            if (rows == null || rows.isEmpty()) {
                return cursor;
            }
            bulkInsert(target, rows);
            this.processed += rows.size();
            if (countCatchup) {
                this.catchupProcessed += rows.size();
            }
            cursor = rows.get(rows.size() - 1).getId();
            this.lastId = cursor;
            if (cursor >= upperBound || rows.size() < batch) {
                return cursor;
            }
        }
        return cursor;
    }

    /** 当前未删除日志最大主键（空表按 0 处理） */
    private long currentMaxId() {
        Long max = auditLogMapper.selectMaxId();
        return max == null ? 0L : max;
    }

    /**
     * 从归档回灌历史到目标索引。归档按 id 覆盖历史区间，返回覆盖到的最大主键 id，
     * 供 MySQL 补尾从该 id 之后开始，避免同一条日志在归档与 MySQL 各写一次（重叠）。
     * 归档 _id 用 eventId（新归档）或主键 id（老归档兜底），与在线写入保持一致，重复写入幂等。
     */
    private long replayArchives(String target, int batch) throws Exception {
        ArchiveReplayService.ReplayStats stats = archiveReplayService.replayAll(batch, rows -> {
            try {
                bulkInsert(target, rows);
            } catch (Exception e) {
                throw new IllegalStateException("归档回灌 bulk 写入失败", e);
            }
        });
        this.archiveRecords = stats.records;
        this.archiveArchivesScanned = stats.archivesScanned;
        this.archiveArchivesSkipped = stats.archivesSkipped;
        this.processed += stats.records;
        log.info("[ES重建] 归档回灌完成：归档 {}/{} 个，还原 {} 条，最大 id={}",
                stats.archivesScanned, stats.archivesScanned + stats.archivesSkipped,
                stats.records, stats.maxId);
        return stats.maxId;
    }

    private void bulkInsert(String target, List<AuditLog> rows) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] nl = "\n".getBytes(StandardCharsets.UTF_8);
        for (AuditLog e : rows) {
            String id = e.getEventId() != null ? e.getEventId() : String.valueOf(e.getId());
            Map<String, Object> action = Map.of("index", Map.of("_index", target, "_id", id));
            out.write(docMapper.objectMapper().writeValueAsBytes(action));
            out.write(nl);
            out.write(docMapper.objectMapper().writeValueAsBytes(docMapper.toDocument(e)));
            out.write(nl);
        }
        out.write(nl); // bulk 要求末尾换行

        Request req = new Request("POST", "/_bulk");
        req.setJsonEntity(out.toString(StandardCharsets.UTF_8));
        Response resp = restClient.performRequest(req);
        String body = new String(resp.getEntity().getContent().readAllBytes(), StandardCharsets.UTF_8);
        Map<String, Object> m = docMapper.readMap(body);
        if (Boolean.TRUE.equals(m.get("errors"))) {
            throw new IllegalStateException("bulk 存在失败项（索引 " + target + "）");
        }
    }

    /** 重建状态（供管理接口轮询） */
    public Map<String, Object> status() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("running", running.get());
        m.put("phase", phase);
        m.put("message", message);
        m.put("processed", processed);
        m.put("lastId", lastId);
        m.put("catchupProcessed", catchupProcessed);
        m.put("targetIndex", targetIndex);
        m.put("targetAnalyzer", targetAnalyzer);
        m.put("previousIndex", previousIndex);
        m.put("startedAt", startedAt);
        m.put("finishedAt", finishedAt);
        m.put("lastCount", lastCount);
        m.put("lastResult", lastResult);
        m.put("index", props.getEsIndex());
        m.put("replayArchivesEnabled", props.isEsReplayArchives());
        m.put("archiveRecords", archiveRecords);
        m.put("archiveArchivesScanned", archiveArchivesScanned);
        m.put("archiveArchivesSkipped", archiveArchivesSkipped);
        return m;
    }

    public boolean isRunning() {
        return running.get();
    }
}
