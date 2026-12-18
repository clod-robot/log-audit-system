package com.audit.collector.adapter;

import com.audit.collector.entity.CollectDatasource;
import com.audit.collector.model.CollectProtocol;
import com.audit.collector.spi.LogSourceAdapter;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.EnumSet;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 被动接收类数据源适配器。
 * <p>
 * Syslog(UDP/TCP)、HTTP 推送、Agent 上报的监听端口由全局服务/接口统一提供，
 * 数据源记录用于来源登记、归属识别与接入令牌绑定，无需为每条数据源单独建连。
 */
@Slf4j
@Component
public class PassiveCollectAdapter implements LogSourceAdapter {

    private static final Set<CollectProtocol> SUPPORTED = EnumSet.of(
            CollectProtocol.SYSLOG_UDP,
            CollectProtocol.SYSLOG_TCP,
            CollectProtocol.SYSLOG_TLS,
            CollectProtocol.HTTP,
            CollectProtocol.AGENT);

    /** 已登记（启用）的被动数据源 */
    private final Set<Long> registered = ConcurrentHashMap.newKeySet();

    @Override
    public Set<CollectProtocol> protocols() {
        return SUPPORTED;
    }

    @Override
    public void start(CollectDatasource datasource) {
        registered.add(datasource.getId());
        log.info("被动采集数据源已登记: {} ({})", datasource.getSourceName(), datasource.getProtocol());
    }

    @Override
    public void stop(Long datasourceId) {
        registered.remove(datasourceId);
    }

    @Override
    public boolean running(Long datasourceId) {
        // 被动模式无独立连接，登记即视为“运行中”；真实数据到达时间由统计服务记录
        return registered.contains(datasourceId);
    }
}
