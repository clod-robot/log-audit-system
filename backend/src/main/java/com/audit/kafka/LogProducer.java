package com.audit.kafka;

import com.audit.netty.SyslogMessage;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.kafka.support.SendResult;
import org.springframework.stereotype.Component;

import java.time.format.DateTimeFormatter;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.CompletableFuture;

/**
 * 日志生产者：将标准化日志发送到 Kafka，供 Logstash 消费入 ES
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class LogProducer {

    private final KafkaTemplate<String, Object> kafkaTemplate;

    private static final String TOPIC_PREFIX = "audit-raw-";
    private static final DateTimeFormatter TS_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    /** 发送 syslog 消息（输出 snake_case 字段，与 Logstash 管道约定一致） */
    public void sendSyslog(SyslogMessage msg) {
        // 以来源 IP 作为分区键，保证同一设备的日志有序
        String key = msg.getClientIp() == null || msg.getClientIp().isBlank() ? "unknown" : msg.getClientIp();
        send(TOPIC_PREFIX + "syslog", key, toMap(msg));
    }

    private static Map<String, Object> toMap(SyslogMessage msg) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("log_type", msg.getLogType());
        m.put("timestamp", msg.getLogTime() == null ? null : msg.getLogTime().format(TS_FMT));
        m.put("hostname", msg.getHostName());
        m.put("program", msg.getProgram());
        m.put("pid", msg.getProcessId());
        m.put("message", msg.getMessage());
        m.put("raw_message", msg.getRawMessage());
        m.put("source_ip", msg.getSourceIp());
        m.put("dest_ip", msg.getDestIp());
        m.put("user_name", msg.getUserName());
        m.put("event_category", msg.getEventCategory());
        m.put("client_ip", msg.getClientIp());
        m.put("vendor", msg.getVendor());
        m.put("threat_level", msg.getThreatLevel());
        if (msg.getFacility() != null && msg.getSeverity() != null) {
            m.put("priority", msg.getFacility() * 8 + msg.getSeverity());
            m.put("severity_num", msg.getSeverity());
        }
        return m;
    }

    /** 异步发送（调用方可通过返回的 Future 感知成功/失败） */
    public CompletableFuture<SendResult<String, Object>> sendAsync(String topic, String key, Object value) {
        try {
            CompletableFuture<SendResult<String, Object>> future = kafkaTemplate.send(topic, key, value);
            future.whenComplete((result, ex) -> {
                if (ex != null) {
                    log.error("Kafka 发送失败 topic={} : {}", topic, ex.getMessage());
                }
            });
            return future;
        } catch (RuntimeException e) {
            // Kafka 不可用时不能把异常抛回 Netty I/O 线程，否则会导致 UDP 接收通道被关闭
            log.error("Kafka 发送异常 topic={} : {}", topic, e.getMessage());
            return CompletableFuture.failedFuture(e);
        }
    }

    /**
     * 发送通用日志：返回异步发送结果，调用方可在 whenComplete 中按成功/失败分别计数。
     * 保留返回值兼容原忽略返回值的调用方；失败不会静默吞掉，异常可通过 Future 感知。
     */
    public CompletableFuture<SendResult<String, Object>> send(String topic, String key, Object value) {
        return sendAsync(topic, key, value);
    }
}
