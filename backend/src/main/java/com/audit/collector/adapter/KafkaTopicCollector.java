package com.audit.collector.adapter;

import com.audit.collector.core.CollectStatsService;
import com.audit.collector.core.DatasourceConfigParser;
import com.audit.collector.core.IngestPipeline;
import com.audit.collector.core.LogNormalizer;
import com.audit.collector.entity.CollectDatasource;
import com.audit.collector.model.CollectProtocol;
import com.audit.collector.model.NormalizedLogEvent;
import com.audit.collector.spi.LogSourceAdapter;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.annotation.PreDestroy;
import lombok.extern.slf4j.Slf4j;
import org.apache.kafka.clients.consumer.ConsumerConfig;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.clients.consumer.ConsumerRecords;
import org.apache.kafka.clients.consumer.KafkaConsumer;
import org.apache.kafka.common.serialization.ByteArrayDeserializer;
import org.springframework.boot.autoconfigure.kafka.KafkaProperties;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Kafka 订阅采集：为每条数据源建立独立消费组，订阅业务系统/自建 MQ 的日志 Topic。
 * <p>
 * 与平台内部 audit-normalized/audit-raw-* 通道隔离：此处只读取用户配置的业务 Topic，
 * 使用独立 group 与手动提交，避免影响平台内部消费位点。
 */
@Slf4j
@Component
public class KafkaTopicCollector implements LogSourceAdapter {

    private static final ObjectMapper JSON = new ObjectMapper();

    private final IngestPipeline pipeline;
    private final CollectStatsService statsService;
    private final DatasourceConfigParser configParser;
    private final KafkaProperties kafkaProperties;

    private final Map<Long, Holder> consumers = new ConcurrentHashMap<>();

    public KafkaTopicCollector(IngestPipeline pipeline, CollectStatsService statsService,
                               DatasourceConfigParser configParser, KafkaProperties kafkaProperties) {
        this.pipeline = pipeline;
        this.statsService = statsService;
        this.configParser = configParser;
        this.kafkaProperties = kafkaProperties;
    }

    @Override
    public Set<CollectProtocol> protocols() {
        return EnumSet.of(CollectProtocol.KAFKA);
    }

    @Override
    public void start(CollectDatasource ds) {
        stop(ds.getId());
        JsonNode cfg = configParser.parse(ds);
        String topic = DatasourceConfigParser.text(cfg, "topic", null);
        if (topic == null) {
            statsService.markError(ds.getId(), "KAFKA: 缺少 topic 配置");
            log.warn("Kafka 数据源[{}] 缺少 topic 配置", ds.getSourceName());
            return;
        }
        Properties props = new Properties();
        props.putAll(kafkaProperties.buildConsumerProperties());
        props.put(ConsumerConfig.KEY_DESERIALIZER_CLASS_CONFIG, ByteArrayDeserializer.class.getName());
        props.put(ConsumerConfig.VALUE_DESERIALIZER_CLASS_CONFIG, ByteArrayDeserializer.class.getName());
        props.put(ConsumerConfig.GROUP_ID_CONFIG,
                DatasourceConfigParser.text(cfg, "groupId", "audit-collect-" + ds.getId()));
        props.put(ConsumerConfig.AUTO_OFFSET_RESET_CONFIG,
                DatasourceConfigParser.text(cfg, "autoOffsetReset", "latest"));
        props.put(ConsumerConfig.ENABLE_AUTO_COMMIT_CONFIG, "false");
        props.put(ConsumerConfig.MAX_POLL_RECORDS_CONFIG,
                String.valueOf(Math.max(1, Math.min(DatasourceConfigParser.integer(cfg, "maxPollRecords", 500), 5000))));

        KafkaConsumer<byte[], byte[]> consumer = new KafkaConsumer<>(props);
        consumer.subscribe(List.of(topic));
        Thread worker = new Thread(() -> consumeLoop(ds, consumer), "collect-kafka-" + ds.getId());
        worker.setDaemon(true);
        consumers.put(ds.getId(), new Holder(consumer, worker));
        worker.start();
        log.info("Kafka 采集已启动: {} topic={} group={}", ds.getSourceName(), topic,
                props.getProperty(ConsumerConfig.GROUP_ID_CONFIG));
    }

    private void consumeLoop(CollectDatasource ds, KafkaConsumer<byte[], byte[]> consumer) {
        try {
            while (!Thread.currentThread().isInterrupted()) {
                ConsumerRecords<byte[], byte[]> records = consumer.poll(Duration.ofMillis(500));
                for (ConsumerRecord<byte[], byte[]> record : records) {
                    try {
                        String raw = record.value() == null ? null : new String(record.value(), java.nio.charset.StandardCharsets.UTF_8);
                        NormalizedLogEvent ev = toEvent(ds, raw);
                        if (ev != null) {
                            pipeline.ingest(ev, ds.getId());
                        }
                    } catch (Exception e) {
                        statsService.markError(ds.getId(), "KAFKA: " + e.getMessage());
                    }
                }
                if (!records.isEmpty()) {
                    consumer.commitSync();
                }
            }
        } catch (org.apache.kafka.common.errors.WakeupException e) {
            log.info("Kafka 采集线程已唤醒退出: {}", ds.getSourceName());
        } catch (Exception e) {
            statsService.markError(ds.getId(), "KAFKA 线程异常: " + e.getMessage());
            log.warn("Kafka 采集线程异常[{}]: {}", ds.getSourceName(), e.getMessage());
        } finally {
            try {
                consumer.close();
            } catch (Exception ignored) {
                // 关闭阶段的异常无需处理
            }
        }
    }

    private NormalizedLogEvent toEvent(CollectDatasource ds, String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        String trimmed = raw.trim();
        if (trimmed.startsWith("{") && trimmed.endsWith("}")) {
            try {
                Map<String, Object> map = JSON.readValue(trimmed, Map.class);
                return LogNormalizer.fromMap(map, ds, ds.getHost(), trimmed);
            } catch (Exception ignored) {
                // 非法 JSON 走文本归一化
            }
        }
        return LogNormalizer.normalize(trimmed, ds, ds.getHost());
    }

    @Override
    public void stop(Long datasourceId) {
        Holder h = consumers.remove(datasourceId);
        if (h == null) {
            return;
        }
        h.consumer().wakeup();
        h.thread().interrupt();
        log.info("Kafka 采集已停止: datasourceId={}", datasourceId);
    }

    @Override
    public boolean running(Long datasourceId) {
        Holder h = consumers.get(datasourceId);
        return h != null && h.thread().isAlive();
    }

    @PreDestroy
    public void shutdown() {
        consumers.keySet().forEach(this::stop);
    }

    private record Holder(KafkaConsumer<byte[], byte[]> consumer, Thread thread) {
    }
}
