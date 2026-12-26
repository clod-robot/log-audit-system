package com.audit.collector.core;

import com.audit.collector.model.NormalizedLogEvent;
import com.audit.concurrent.MetricsCollector;
import com.audit.concurrent.RingBuffer;
import com.audit.concurrent.ThreadPoolManager;
import com.audit.kafka.LogProducer;
import com.audit.normalizer.aggregate.LogAggregator;
import com.audit.rule.RuleEngine;
import com.audit.search.SearchProperties;
import com.audit.service.LogService;
import com.audit.threatintel.ThreatIntelService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.time.LocalDateTime;
import java.util.Map;

/**
 * 统一入湖管道（多源异构采集的公共出口）
 * <p>
 * 数据流与既有 Syslog 链路保持一致：
 * RingBuffer 批量刷盘 -> Kafka(audit-normalized) -> native 落 MySQL；
 * 同时投递原始通道 audit-raw-* 供 Logstash 写 Elasticsearch。
 * 规则引擎复用同一入口，保证所有协议都能触发关联分析。
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class IngestPipeline {

    private final RingBuffer<Map<String, Object>> ringBuffer;
    private final LogProducer logProducer;
    private final MetricsCollector metrics;
    private final ThreadPoolManager poolManager;
    private final LogService logService;
    private final RuleEngine ruleEngine;
    private final CollectStatsService statsService;
    /** 重复日志聚合：同窗口内结构相同的日志只落一条，重复次数累加到 repeat_count */
    private final LogAggregator logAggregator;
    private final SearchProperties searchProperties;
    /** 威胁情报 IOC 匹配（P0）：异步、开关控制，默认关闭不影响既有链路 */
    private final ThreatIntelService threatIntelService;

    /**
     * 投递一条归一化日志
     *
     * @param event        统一事件
     * @param datasourceId 数据源ID（用于采集量/健康度统计，可为空）
     */
    public void ingest(NormalizedLogEvent event, Long datasourceId) {
        if (event == null) {
            return;
        }
        metrics.increment("logs.received");
        statsService.markReceived(datasourceId);

        // 重复日志聚合：命中窗口的重复项复用 leader 的 event_id，
        // 由落库层累加 repeat_count，不产生冗余行。
        LogAggregator.Outcome aggregation = logAggregator.classify(event);
        boolean duplicate = aggregation.duplicate();
        // 聚合器返回最终事件 ID（首条为自身/新生成，重复项为 leader ID）
        event.setEventId(aggregation.eventId());
        event.setAggregateDuplicate(duplicate);
        if (duplicate) {
            metrics.increment("logs.suppressed");
        }
        if (event.getRepeatCount() == null || event.getRepeatCount() < 1) {
            event.setRepeatCount(1);
        }
        if (event.getLastTime() == null) {
            event.setLastTime(event.getLogTime() == null ? LocalDateTime.now() : event.getLogTime());
        }

        Map<String, Object> record = event.toRecord();
        if (!ringBuffer.publish(record)) {
            // 背压：缓冲满时异步直写，尽最大努力不丢日志
            metrics.increment("logs.backpressure");
            appendDirectly(record);
        }
        // 原始全文通道（Logstash topics_pattern = audit-raw-.*）
        // 重复项不再写原始通道，否则 Elasticsearch 侧会与 MySQL 的聚合口径不一致。
        // 异步投递到写线程池：Kafka 元数据抖动时 send 最多阻塞 max.block.ms，
        // 不能在采集/HTTP 线程上承担这段延迟（raw map 也在池内构建，降低调用线程开销）。
        if (!duplicate && searchProperties.isRawChannelEnabled()) {
            String topic = "audit-raw-" + topicSlug(event.getLogType());
            String rawKey = String.valueOf(record.get("fingerprint"));
            try {
                poolManager.getWritePool().submit(() -> {
                    try {
                        // REL-02：发送成功回调里才累加已发送计数，失败计入失败指标/告警
                        var future = logProducer.send(topic, rawKey, event.toRawMap());
                        if (future == null) {
                            metrics.increment("logs.raw_dropped");
                            log.warn("原始日志通道发送未返回结果 topic={}", topic);
                            return;
                        }
                        future.whenComplete((result, ex) -> {
                            if (ex != null) {
                                metrics.increment("logs.raw_dropped");
                                log.warn("原始日志通道投递失败 topic={}: {}", topic, ex.getMessage());
                            } else {
                                metrics.increment("logs.raw_sent");
                            }
                        });
                    } catch (Exception e) {
                        metrics.increment("logs.raw_dropped");
                        log.warn("原始日志通道投递失败: {}", e.getMessage());
                    }
                });
            } catch (RuntimeException e) {
                metrics.increment("logs.raw_dropped");
                log.warn("原始日志通道线程池不可用: {}", e.getMessage());
            }
        }
        // 关联分析（异步、有界队列，不阻塞采集线程）；重复日志同样参与评估，
        // 暴力破解等阈值规则依赖重复次数，聚合只影响存储，不影响检测。
        ruleEngine.evaluateAsync(event.toSyslogMessage());

        // 威胁情报 IOC 匹配（P0）：异步、有界提交，不阻塞采集线程。
        // service 内部有 enabled 开关，默认关闭时几乎零开销；重复日志也参与匹配，
        // 因为去重窗口本身会抑制重复告警。
        try {
            // PERF-03：威胁情报匹配使用独立 tiMatchPool，避免与告警/检测链路共用 alertPool 造成饥饿
            poolManager.getTiMatchPool().submit(() -> {
                try {
                    threatIntelService.onLog(record);
                } catch (Exception e) {
                    log.debug("IOC 匹配任务异常: {}", e.getMessage());
                }
            });
        } catch (RuntimeException e) {
            metrics.increment("ti.pool_dropped");
            log.debug("IOC 匹配线程池不可用: {}", e.getMessage());
        }
    }

    private void appendDirectly(Map<String, Object> record) {
        try {
            poolManager.getWritePool().submit(() -> {
                try {
                    logService.saveNormalizedLog(record);
                } catch (Exception e) {
                    log.error("采集直写落库失败: {}", e.getMessage());
                }
            });
        } catch (RuntimeException e) {
            log.error("采集直写线程池不可用: {}", e.getMessage());
        }
    }

    private static String topicSlug(String logType) {
        if (logType == null || logType.isBlank()) {
            return "unknown";
        }
        return logType.toLowerCase().replace('_', '-');
    }
}
