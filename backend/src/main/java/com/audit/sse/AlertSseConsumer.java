package com.audit.sse;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Map;

/**
 * 主进程消费采集进程转发的告警，推给本进程建立的 SSE 连接。
 *
 * <p>仅 web 角色加载。采集进程产生告警时已落库、通知、响应联动（RuleEngine.raiseAlert），
 * 这里只补上"前端实时可见"这一环。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
@ConditionalOnProperty(name = "audit.role", havingValue = "web", matchIfMissing = true)
public class AlertSseConsumer {

    private final SseEmitterManager sseEmitterManager;

    @KafkaListener(topics = "audit-alert-sse", groupId = "audit-alert-sse-group")
    public void consume(List<ConsumerRecord<String, Map<String, Object>>> records) {
        for (ConsumerRecord<String, Map<String, Object>> record : records) {
            Map<String, Object> dto = record.value();
            if (dto == null) continue;
            try {
                sseEmitterManager.pushAlert(dto);
            } catch (Exception e) {
                log.debug("告警 SSE 中转推送失败: {}", e.getMessage());
            }
        }
    }
}
