package com.audit.kafka;

import com.audit.service.LogService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.springframework.dao.DataAccessException;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.kafka.listener.BatchListenerFailedException;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Kafka 消费者：接收批量通道下发（audit-normalized）的结构化日志，落库 MySQL 元数据
 * （原始全文在 Logstash 阶段已写入 Elasticsearch）
 *
 * <p>容错设计（配合 {@link KafkaErrorHandlingConfig}）：</p>
 * <ul>
 *   <li>整批写入成功：一次批量 INSERT，吞吐最优；</li>
 *   <li>整批失败且属于基础设施故障（连接、锁、超时）：整批重试，绝不丢数据；</li>
 *   <li>整批失败且属于数据非法：逐条隔离定位毒消息，只把毒消息交给 DLT，
 *       其余记录正常入库，避免一条脏数据卡死整个分区。</li>
 * </ul>
 */
@Slf4j
@Component
@RequiredArgsConstructor
@ConditionalOnProperty(name = "audit.role", havingValue = "web", matchIfMissing = true)
public class LogConsumer {

    private final LogService logService;

    /**
     * 批量消费：配置 spring.kafka.listener.type=batch 后，容器一次交付一批记录。
     * 批量落库显著降低 MySQL 往返次数；异常处理策略见类注释。
     */
    @KafkaListener(topics = "audit-normalized", groupId = "audit-backend-group")
    public void consumeNormalized(List<ConsumerRecord<String, Map<String, Object>>> records) {
        if (records == null || records.isEmpty()) {
            return;
        }
        List<ConsumerRecord<String, Map<String, Object>>> valid = new ArrayList<>(records.size());
        int nullValues = 0;
        for (ConsumerRecord<String, Map<String, Object>> r : records) {
            if (r.value() != null) {
                valid.add(r);
            } else {
                nullValues++;
            }
        }
        if (nullValues > 0) {
            // 空值记录通常是墓碑消息或反序列化失败后的占位；必须留痕，避免"静默丢日志"
            log.warn("批量中出现 {} 条空值记录，已跳过（请检查上游是否发送空消息）", nullValues);
        }
        if (valid.isEmpty()) {
            return;
        }
        List<Map<String, Object>> batch = new ArrayList<>(valid.size());
        for (ConsumerRecord<String, Map<String, Object>> r : valid) {
            batch.add(r.value());
        }
        try {
            logService.saveNormalizedLogBatch(batch);
        } catch (Exception batchError) {
            log.error("批量消费规范化日志失败, size={}", batch.size(), batchError);
            // 必须向上抛出：否则异常被吞掉后 offset 照常提交，审计日志会静默丢失。
            if (!isPoisonCandidate(batchError)) {
                // 基础设施类故障：整批重试。重复写入由 event_id 唯一键 + ON DUPLICATE KEY 幂等吸收
                throw new IllegalStateException("审计日志批量落库失败", batchError);
            }
            BatchListenerFailedException poison = isolatePoison(valid);
            if (poison != null) {
                throw poison;
            }
            // 逐条重放全部成功（原失败为偶发），或单条也命中了基础设施故障：整批重试更安全
            throw new IllegalStateException("审计日志批量落库失败", batchError);
        }
    }

    /**
     * 逐条隔离：重新逐条写入以定位毒消息。
     *
     * @return 毒消息异常（交由容器跳过并投递 DLT）；无法确认毒消息时返回 null，表示应整批重试
     */
    private BatchListenerFailedException isolatePoison(
            List<ConsumerRecord<String, Map<String, Object>>> records) {
        for (ConsumerRecord<String, Map<String, Object>> record : records) {
            try {
                logService.saveNormalizedLogBatch(List.of(record.value()));
            } catch (Exception single) {
                if (isPoisonCandidate(single)) {
                    log.error("定位到毒消息，转入死信队列: topic={} partition={} offset={}",
                            record.topic(), record.partition(), record.offset(), single);
                    return new BatchListenerFailedException("毒消息（数据非法），转入死信队列", single, record);
                }
                log.warn("单条隔离命中基础设施故障，放弃隔离并整批重试: {}", single.getMessage());
                return null;
            }
        }
        return null;
    }

    /**
     * 是否属于"数据本身非法"（毒消息）。
     *
     * <p>只有确定性失败才值得隔离：约束冲突、非法参数、类型不匹配；
     * 其余 {@link DataAccessException}（连接池耗尽、死锁、超时）视为可重试。</p>
     */
    private static boolean isPoisonCandidate(Throwable error) {
        Throwable cursor = error;
        // 异常链最多追溯 8 层，避免畸形包装导致长时间遍历
        for (int depth = 0; cursor != null && depth < 8; depth++) {
            if (cursor instanceof DataIntegrityViolationException
                    || cursor instanceof IllegalArgumentException
                    || cursor instanceof ClassCastException) {
                return true;
            }
            if (cursor instanceof DataAccessException) {
                return false;
            }
            cursor = cursor.getCause();
        }
        return false;
    }
}
