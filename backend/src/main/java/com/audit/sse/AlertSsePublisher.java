package com.audit.sse;

import java.util.Map;

/**
 * 告警实时推送出口（解耦 RuleEngine 与具体推送方式）
 *
 * <p>拆出采集进程后，告警在采集侧产生，但 SSE 连接对象保存在主进程 JVM 内。
 * 因此推送方式随角色不同：</p>
 * <ul>
 *   <li>web 角色（主进程）：{@link LocalAlertSsePublisher} 直接推本进程的 SSE 连接；</li>
 *   <li>collector 角色（采集进程）：{@link KafkaAlertSsePublisher} 发 Kafka topic，
 *       由主进程的 {@code AlertSseConsumer} 消费后推 SSE。</li>
 * </ul>
 */
public interface AlertSsePublisher {
    void pushAlert(Map<String, Object> alert);
}
