package com.audit.netty;

import com.audit.collector.core.SyslogAutoRegistrationService;
import com.audit.concurrent.MetricsCollector;
import com.audit.concurrent.RingBuffer;
import com.audit.concurrent.ThreadPoolManager;
import com.audit.kafka.LogProducer;
import com.audit.rule.RuleEngine;
import com.audit.search.SearchProperties;
import com.audit.service.LogService;
import io.netty.channel.ChannelHandler;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.SimpleChannelInboundHandler;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.HashMap;
import java.util.Map;

/**
 * Syslog 消息处理器（多线程优化版）
 *
 * 接收线程只做极轻量的入队操作（RingBuffer 无锁发布），
 * 后续 Kafka 发送、规则评估全部异步化，接收吞吐大幅提升。
 */
@Slf4j
@ChannelHandler.Sharable
@Component
@RequiredArgsConstructor
public class SyslogChannelHandler extends SimpleChannelInboundHandler<SyslogMessage> {

    private final LogProducer logProducer;
    private final RuleEngine ruleEngine;
    private final RingBuffer<Map<String, Object>> ringBuffer;
    private final MetricsCollector metrics;
    private final LogService logService;
    private final ThreadPoolManager poolManager;
    private final SyslogAutoRegistrationService autoRegistration;
    private final SearchProperties searchProperties;

    @Override
    protected void channelRead0(ChannelHandlerContext ctx, SyslogMessage msg) {
        metrics.increment("logs.received");

        // 0) 首次上报自动登记数据源（异步，不阻塞收包线程；内部按 IP+协议去重）
        try {
            autoRegistration.register(msg.getClientIp(), msg.getTransport());
        } catch (Exception e) {
            log.debug("自动登记触发失败: {}", e.getMessage());
        }

        // 1) 轻量入队：转换为结构化 Map 写入无锁 RingBuffer（批量刷盘 Worker 消费）
        Map<String, Object> record = toRecord(msg);
        if (!ringBuffer.publish(record)) {
            // 背压：缓冲已满。原实现改为直接发 Kafka，但该通道只进 ES、不进 MySQL，
            // 且后续第 3 步还会再发一次，导致 ES 文档重复。这里改为异步直写 MySQL 落库。
            metrics.increment("logs.backpressure");
            appendDirectly(record);
        }

        // 2) 异步规则评估（有界线程池，队列满时丢弃评估，不阻塞 Netty I/O 线程）
        ruleEngine.evaluateAsync(msg);

        // 3) 原始日志实时通道 -> Logstash -> Elasticsearch（全文检索）
        //    与 IngestPipeline 保持一致：仅当 audit.search.raw-channel-enabled=true 时启用；
        //    关闭时不为每条日志创建虚拟线程任务与 Kafka 消息，避免无效吞吐损耗。
        //    修复 P0-1：Kafka 抖动时 send 绝不能在 Netty I/O 线程上执行，统一投递到写线程池。
        if (!searchProperties.isRawChannelEnabled()) {
            metrics.increment("logs.raw_gated");
            return;
        }
        try {
            poolManager.getWritePool().submit(() -> logProducer.sendSyslog(msg));
        } catch (RuntimeException e) {
            metrics.increment("logs.raw_dropped");
            log.warn("原始日志通道投递失败: {}", e.getMessage());
        }
    }

    /** 背压兜底：丢给写入线程池直写 MySQL；线程池不可用则同步写，尽最大努力不丢日志 */
    private void appendDirectly(Map<String, Object> record) {
        try {
            poolManager.getWritePool().submit(() -> safePersist(record));
        } catch (RuntimeException e) {
            safePersist(record);
        }
    }

    private void safePersist(Map<String, Object> record) {
        try {
            logService.saveNormalizedLog(record);
            metrics.increment("logs.direct_persist");
        } catch (Exception e) {
            log.error("背压直写失败，日志可能丢失: {}", e.getMessage());
        }
    }

    private Map<String, Object> toRecord(SyslogMessage msg) {
        Map<String, Object> r = new HashMap<>();
        r.put("fingerprint", msg.getRawMessage() == null ? System.nanoTime() : msg.getRawMessage().hashCode());
        r.put("logType", msg.getLogType());
        r.put("vendor", msg.getVendor());
        r.put("hostName", msg.getHostName());
        r.put("sourceIp", msg.getSourceIp());
        r.put("destIp", msg.getDestIp());
        r.put("userName", msg.getUserName());
        r.put("threatLevel", msg.getThreatLevel());
        r.put("eventCategory", msg.getEventCategory());
        r.put("message", msg.getMessage());
        r.put("rawMessage", msg.getRawMessage());
        r.put("logTime", msg.getLogTime() == null ? System.currentTimeMillis()
                : msg.getLogTime().atZone(java.time.ZoneId.systemDefault()).toInstant().toEpochMilli());
        return r;
    }

    @Override
    public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
        log.warn("Syslog 连接异常: {}", cause.getMessage());
        ctx.close();
    }
}
