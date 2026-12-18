package com.audit.sse;

import com.audit.kafka.LogProducer;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

import java.util.Map;

/**
 * 采集进程（collector 角色）告警推送：把告警 DTO 发到 Kafka topic，
 * 由主进程的 AlertSseConsumer 消费后推给实际建立在其 JVM 内的 SSE 连接。
 */
@Slf4j
@Component
@RequiredArgsConstructor
@ConditionalOnProperty(name = "audit.role", havingValue = "collector")
public class KafkaAlertSsePublisher implements AlertSsePublisher {

    static final String TOPIC = "audit-alert-sse";

    private final LogProducer logProducer;

    @Override
    public void pushAlert(Map<String, Object> alert) {
        try {
            logProducer.send(TOPIC, String.valueOf(alert.get("id") == null ? System.nanoTime() : alert.get("id")), alert);
        } catch (Exception e) {
            log.warn("告警 SSE 中转投递失败: {}", e.getMessage());
        }
    }
}
