package com.audit.kafka;

import lombok.extern.slf4j.Slf4j;
import org.apache.kafka.common.TopicPartition;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.kafka.listener.DeadLetterPublishingRecoverer;
import org.springframework.kafka.listener.DefaultErrorHandler;
import org.springframework.kafka.support.serializer.DeserializationException;
import org.springframework.util.backoff.FixedBackOff;

/**
 * 【容错设计】Kafka 消费错误处理：有限重试 + 死信队列（DLT）兜底
 *
 * <p>批量消费的两个致命场景：</p>
 * <ol>
 *   <li><b>毒消息（poison message）</b>：反序列化失败或数据本身非法，无论重试多少次都会失败。
 *       批量模式下若只做整批重试，分区会被永久卡住，后续正常日志全部积压。</li>
 *   <li><b>基础设施抖动</b>：数据库连接断开、锁等待超时等，属于可恢复错误，必须重试。</li>
 * </ol>
 *
 * <p>处理策略：</p>
 * <ul>
 *   <li>反序列化异常、数据完整性异常等"确定性失败"不重试，直接投递到 {@code <topic>.DLT}；</li>
 *   <li>其余异常按 1s 间隔重试 2 次，仍失败则逐条进入 DLT，避免整批数据被反复回放；</li>
 *   <li>LogConsumer 在整批失败时逐条隔离，只有确认为毒消息才抛
 *       {@link org.springframework.kafka.listener.BatchListenerFailedException}，
 *       容器据此提交前面的 offset 并只重试失败那一条。</li>
 * </ul>
 *
 * <p><b>运维要求</b>：生产环境建议预先创建 DLT 主题并设置与源主题相同的分区数
 * （默认的 Kafka 自动建主题只有 1 个分区，源主题分区数 &gt; 1 时会因分区不存在而投递失败）：</p>
 * <pre>
 * kafka-topics.sh --bootstrap-server localhost:9092 --create \
 *   --topic audit-normalized.DLT --partitions 3 --replication-factor 1
 * </pre>
 */
@Slf4j
@Configuration
public class KafkaErrorHandlingConfig {

    /** 死信主题后缀 */
    public static final String DLT_SUFFIX = ".DLT";

    /** 可重试次数（不含首次消费）：基础设施抖动约有 3 秒恢复窗口 */
    private static final long RETRY_TIMES = 3L;

    /** 重试间隔（毫秒） */
    private static final long RETRY_INTERVAL_MS = 1000L;

    @Bean
    public DefaultErrorHandler kafkaErrorHandler(KafkaTemplate<String, Object> kafkaTemplate) {
        // 死信投递：保持与原记录相同的分区号，便于按分区排查；不改变 key，保证同设备日志的局部有序
        DeadLetterPublishingRecoverer recoverer = new DeadLetterPublishingRecoverer(
                kafkaTemplate,
                (record, ex) -> new TopicPartition(record.topic() + DLT_SUFFIX, record.partition()));
        DefaultErrorHandler handler = new DefaultErrorHandler(
                recoverer, new FixedBackOff(RETRY_INTERVAL_MS, RETRY_TIMES));
        // 确定性失败不重试，直接进死信：反序列化失败、数据约束冲突、非法参数重试多少次结果都一样
        handler.addNotRetryableExceptions(
                DeserializationException.class,
                DataIntegrityViolationException.class,
                IllegalArgumentException.class);
        // 成功转入死信后提交 offset，否则分区会在同一批记录上反复回放
        handler.setCommitRecovered(true);
        log.info("Kafka 错误处理已启用: 重试 {} 次/{}ms, 死信主题后缀 {}",
                RETRY_TIMES, RETRY_INTERVAL_MS, DLT_SUFFIX);
        return handler;
    }
}
