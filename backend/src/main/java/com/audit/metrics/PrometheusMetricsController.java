package com.audit.metrics;

import com.audit.concurrent.MetricsCollector;
import com.audit.concurrent.ThreadPoolManager;
import com.audit.search.EsLogIndexWriter;
import jakarta.annotation.PostConstruct;
import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.lang.management.ManagementFactory;
import java.lang.management.MemoryMXBean;
import java.lang.management.MemoryUsage;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Map;
import java.util.Set;

/**
 * 轻量 Prometheus 指标端点（{@code GET /api/metrics}，text/plain 0.0.4 格式）。
 *
 * <p>不引入 actuator/micrometer 依赖，直接读取进程内已有的无锁计数器：</p>
 * <ul>
 *   <li>采集/告警/情报丢弃：{@link MetricsCollector}（logs.* / alerts.* / ti.* / sse.*）</li>
 *   <li>线程池队列深度/活跃任务：{@link ThreadPoolManager#metrics()}</li>
 *   <li>ES 写入成功/失败：{@link EsLogIndexWriter#stats()}（仅 ES 版本存在）</li>
 *   <li>ES 检索耗时直方图/错误/慢查询：{@link SearchMetrics}</li>
 *   <li>JVM 堆与线程数：{@link ManagementFactory}</li>
 * </ul>
 *
 * <p><b>访问控制</b>（SecurityConfig 对 /metrics 放行后由此处把关）：
 * 配置了 {@code audit.metrics.token}（env {@code AUDIT_METRICS_TOKEN}）时要求
 * {@code Authorization: Bearer <token>} 且常量时间比较；未配置时仅允许回环地址访问。
 * 注意：若部署在 Nginx 反向代理之后，回环判断看到的是代理地址，生产必须配置令牌。</p>
 */
@Slf4j
@RestController
public class PrometheusMetricsController {

    private static final Set<String> LOOPBACK = Set.of("127.0.0.1", "0:0:0:0:0:0:0:1", "::1");
    private static final MediaType PROM_TEXT = MediaType.parseMediaType("text/plain; version=0.0.4; charset=utf-8");

    private final MetricsCollector collector;
    private final ThreadPoolManager poolManager;
    private final ObjectProvider<EsLogIndexWriter> esWriterProvider;
    private final SearchMetrics searchMetrics;
    private final String metricsToken;

    public PrometheusMetricsController(MetricsCollector collector,
                                       ThreadPoolManager poolManager,
                                       ObjectProvider<EsLogIndexWriter> esWriterProvider,
                                       SearchMetrics searchMetrics,
                                       @Value("${audit.metrics.token:}") String metricsToken) {
        this.collector = collector;
        this.poolManager = poolManager;
        this.esWriterProvider = esWriterProvider;
        this.searchMetrics = searchMetrics;
        this.metricsToken = metricsToken == null ? "" : metricsToken.trim();
    }

    @PostConstruct
    public void warnIfOpen() {
        if (metricsToken.isEmpty()) {
            log.info("[指标] 未配置 AUDIT_METRICS_TOKEN：/api/metrics 仅允许回环地址访问（经反向代理部署时必须配置令牌）");
        }
    }

    @GetMapping(value = "/metrics", produces = "text/plain; version=0.0.4; charset=utf-8")
    public ResponseEntity<String> metrics(HttpServletRequest request) {
        if (!authorized(request)) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN)
                    .contentType(MediaType.TEXT_PLAIN)
                    .body("forbidden\n");
        }
        return ResponseEntity.ok()
                .contentType(PROM_TEXT)
                .body(render());
    }

    /** 令牌优先；未配置令牌时仅回环来源允许 */
    boolean authorized(HttpServletRequest request) {
        if (!metricsToken.isEmpty()) {
            String auth = request.getHeader(HttpHeaders.AUTHORIZATION);
            if (auth == null || !auth.startsWith("Bearer ")) {
                return false;
            }
            byte[] expected = metricsToken.getBytes(StandardCharsets.UTF_8);
            byte[] actual = auth.substring("Bearer ".length()).trim().getBytes(StandardCharsets.UTF_8);
            return MessageDigest.isEqual(expected, actual);
        }
        String remote = request.getRemoteAddr();
        return remote != null && LOOPBACK.contains(remote);
    }

    /** 渲染 Prometheus 文本格式（包内可见便于单测） */
    String render() {
        StringBuilder sb = new StringBuilder(2048);

        counter(sb, "audit_logs_received_total", "采集收到的日志条数", collector.get("logs.received"));
        counter(sb, "audit_logs_persisted_total", "落库持久化成功的日志条数", collector.get("logs.persisted"));
        counter(sb, "audit_logs_suppressed_total", "被重复聚合抑制的日志条数", collector.get("logs.suppressed"));
        counter(sb, "audit_logs_backpressure_total", "触发背压的日志条数", collector.get("logs.backpressure"));
        counter(sb, "audit_logs_raw_sent_total", "原始通道发送成功的日志条数", collector.get("logs.raw_sent"));
        counter(sb, "audit_logs_raw_dropped_total", "原始通道丢弃的日志条数", collector.get("logs.raw_dropped"));
        counter(sb, "audit_collect_stats_flush_failed_total", "采集统计计数回写失败次数", collector.get("collect.stats.flush_failed"));
        counter(sb, "audit_logs_direct_persist_total", "直写落库的日志条数", collector.get("logs.direct_persist"));
        counter(sb, "audit_alerts_evaluated_total", "进入规则评估的日志条数", collector.get("logs.evaluated"));
        counter(sb, "audit_logs_eval_completed_total", "规则评估实际完成的日志条数", collector.get("logs.eval.completed"));
        counter(sb, "audit_logs_eval_hint_skipped_total", "字面量预过滤跳过的规则评估次数", collector.get("logs.eval.hint_skipped"));
        counter(sb, "audit_logs_raw_gated_total", "原始通道关闭时按配置门控的日志条数", collector.get("logs.raw_gated"));
        // OPT-K4：Kafka→MySQL 消费落库链路可观测性（web 进程 /api/metrics）
        counter(sb, "audit_logs_consumed_total", "Kafka 消费到的规范化日志条数", collector.get("logs.consume.records"));
        counter(sb, "audit_logs_consume_enriched_total", "消费侧解析补全与实体转换完成的日志条数", collector.get("logs.consume.enriched"));
        counter(sb, "audit_logs_mysql_inserted_total", "MySQL 批量插入的普通日志实体数", collector.get("logs.mysql.inserted"));
        counter(sb, "audit_logs_mysql_aggregated_total", "MySQL 批量累加的重复聚合实体数", collector.get("logs.mysql.aggregated"));
        counter(sb, "audit_logs_consume_detect_dropped_total", "落库后实时检测任务被拒绝的次数", collector.get("logs.consume.detect_dropped"));
        counter(sb, "audit_logs_consume_persist_ms_total", "MySQL 批量落库累计耗时毫秒", collector.get("logs.mysql.persist_ms"));
        // OPT-C4：检测查库治理（缓存命中/回源）
        counter(sb, "audit_detect_cache_hit_total", "实时检测查询缓存命中次数", collector.get("detect.cache.hit"));
        counter(sb, "audit_detect_cache_miss_total", "实时检测查询缓存未命中回源次数", collector.get("detect.cache.miss"));
        counter(sb, "audit_alerts_raised_total", "触发的告警数", collector.get("alerts.raised"));
        counter(sb, "audit_alerts_eval_dropped_total", "告警评估线程池满被丢弃的评估数", collector.get("alerts.eval.dropped"));
        counter(sb, "audit_threatintel_pool_dropped_total", "情报匹配线程池满被丢弃的匹配数", collector.get("ti.pool_dropped"));
        counter(sb, "audit_sse_sent_total", "SSE 推送成功次数", collector.get("sse.sent"));
        counter(sb, "audit_sse_dropped_total", "SSE 推送丢弃次数", collector.get("sse.dropped"));
        counter(sb, "audit_alerts_posthook_failed_total", "告警后置链路（归并/通知/响应/SOAR）失败次数", collector.get("alerts.posthook_failed"));
        counter(sb, "audit_logs_ingest_rate_limited_total", "接入通道被限流拒绝的请求次数", collector.get("ingest.rate_limited"));
        counter(sb, "audit_netflow_packets_received_total", "NetFlow/IPFIX 收到的 UDP 报文数", collector.get("netflow.packets_received"));
        counter(sb, "audit_netflow_decoded_total", "NetFlow/IPFIX 成功解析的报文数", collector.get("netflow.decoded"));
        counter(sb, "audit_netflow_dropped_total", "NetFlow/IPFIX 丢弃的报文数（超长/白名单外/解析失败）", collector.get("netflow.dropped"));
        counter(sb, "audit_netflow_unknown_template_total", "NetFlow v9/IPFIX 未知模板丢弃次数", collector.get("netflow.unknown_template"));

        // 线程池队列深度与活跃任务数
        Map<String, Object> pools = poolManager == null ? null : poolManager.metrics();
        if (pools != null) {
            String[] poolNames = {"parse", "compress", "index", "alert", "tiMatch",
                    "writePool", "ssePool", "aggregatePool", "notifyPool",
                    "consumeEnrich", "consumeDetect"};
            sb.append("# HELP audit_pool_queue_depth 线程池队列积压任务数\n");
            sb.append("# TYPE audit_pool_queue_depth gauge\n");
            for (String name : poolNames) {
                Object info = pools.get(name);
                if (info instanceof Map<?, ?> pm && pm.get("queue") instanceof Number n) {
                    sb.append("audit_pool_queue_depth{pool=\"").append(name).append("\"} ").append(n).append('\n');
                }
            }
            sb.append("# HELP audit_pool_active_tasks 线程池活跃任务数\n");
            sb.append("# TYPE audit_pool_active_tasks gauge\n");
            for (String name : poolNames) {
                Object info = pools.get(name);
                if (info instanceof Map<?, ?> pm && pm.get("active") instanceof Number n) {
                    sb.append("audit_pool_active_tasks{pool=\"").append(name).append("\"} ").append(n).append('\n');
                }
            }
            sb.append("# HELP audit_pool_rejected_total 线程池饱和拒绝任务数\n");
            sb.append("# TYPE audit_pool_rejected_total counter\n");
            for (String name : poolNames) {
                Object info = pools.get(name);
                if (info instanceof Map<?, ?> pm && pm.get("rejected") instanceof Number n) {
                    sb.append("audit_pool_rejected_total{pool=\"").append(name).append("\"} ").append(n).append('\n');
                }
            }
        }

        // ES 写入计数（仅 ES 版本存在）
        EsLogIndexWriter esWriter = esWriterProvider == null ? null : esWriterProvider.getIfAvailable();
        if (esWriter != null) {
            Map<String, Object> st = esWriter.stats();
            counter(sb, "audit_es_index_write_total", "ES 写入成功的日志条数", asLong(st.get("indexedTotal")));
            counter(sb, "audit_es_index_write_failed_total", "ES 写入失败的日志条数", asLong(st.get("failedTotal")));
            counter(sb, "audit_es_index_write_retried_total", "ES bulk 失败重试次数", asLong(st.get("retriedTotal")));
            counter(sb, "audit_es_index_bulk_requests_total", "ES bulk 请求次数", asLong(st.get("bulkRequests")));
            counter(sb, "audit_es_index_bulk_failures_total", "ES bulk 失败请求次数", asLong(st.get("bulkFailures")));
            counter(sb, "audit_es_index_bulk_ms_total", "ES bulk 请求累计耗时毫秒", asLong(st.get("bulkMsTotal")));
            counter(sb, "audit_es_index_bytes_total", "ES bulk 请求体累计字节数", asLong(st.get("bytesTotal")));
        }

        // ES 检索耗时/错误/慢查询
        counter(sb, "audit_es_search_requests_total", "ES 检索/聚合请求总次数", searchMetrics.count());
        counter(sb, "audit_es_search_errors_total", "ES 检索/聚合失败次数", searchMetrics.errors());
        counter(sb, "audit_es_search_slow_queries_total", "ES 检索/聚合慢查询次数", searchMetrics.slow());
        // BUG-10：同一指标族只保留 histogram（_bucket/_sum/_count），不再额外输出同名 summary 的 _sum
        sb.append("# HELP audit_es_search_duration_ms ES 检索/聚合耗时直方图（毫秒）\n");
        sb.append("# TYPE audit_es_search_duration_ms histogram\n");
        long[] bounds = searchMetrics.bucketBoundsMs();
        long[] raw = searchMetrics.bucketCounts();
        long cumulative = 0;
        for (int i = 0; i < bounds.length; i++) {
            cumulative += raw[i];
            sb.append("audit_es_search_duration_ms_bucket{le=\"").append(bounds[i]).append("\"} ")
                    .append(cumulative).append('\n');
        }
        cumulative += raw[bounds.length];
        sb.append("audit_es_search_duration_ms_bucket{le=\"+Inf\"} ").append(cumulative).append('\n');
        sb.append("audit_es_search_duration_ms_sum ").append(searchMetrics.sumMs()).append('\n');
        sb.append("audit_es_search_duration_ms_count ").append(searchMetrics.count()).append('\n');

        // JVM
        MemoryMXBean mem = ManagementFactory.getMemoryMXBean();
        MemoryUsage heap = mem.getHeapMemoryUsage();
        sb.append("# HELP audit_jvm_memory_used_bytes JVM 堆已用字节\n");
        sb.append("# TYPE audit_jvm_memory_used_bytes gauge\n");
        sb.append("audit_jvm_memory_used_bytes ").append(heap.getUsed()).append('\n');
        sb.append("# HELP audit_jvm_memory_max_bytes JVM 堆最大字节（-1 表示未设上限）\n");
        sb.append("# TYPE audit_jvm_memory_max_bytes gauge\n");
        sb.append("audit_jvm_memory_max_bytes ").append(heap.getMax()).append('\n');
        sb.append("# HELP audit_jvm_threads_live JVM 存活线程数\n");
        sb.append("# TYPE audit_jvm_threads_live gauge\n");
        sb.append("audit_jvm_threads_live ").append(ManagementFactory.getThreadMXBean().getThreadCount()).append('\n');

        return sb.toString();
    }

    private static void counter(StringBuilder sb, String name, String help, long value) {
        sb.append("# HELP ").append(name).append(' ').append(help).append('\n');
        sb.append("# TYPE ").append(name).append(" counter\n");
        sb.append(name).append(' ').append(value).append('\n');
    }

    private static long asLong(Object o) {
        return o instanceof Number n ? n.longValue() : 0L;
    }
}
