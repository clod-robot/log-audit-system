package com.audit.collector.spi;

import com.audit.collector.entity.CollectDatasource;
import com.audit.collector.model.CollectProtocol;

import java.util.Set;

/**
 * 采集器 SPI（策略模式）
 * <p>
 * 每种协议实现一个 Adapter，由 {@link AdapterRegistry} 按协议路由；
 * 生命周期由 {@code DatasourceLifecycleManager} 统一编排，新增协议无需修改调度代码。
 */
public interface LogSourceAdapter {

    /** 该适配器支持的协议（一个适配器可支持多个协议，如被动 Syslog） */
    Set<CollectProtocol> protocols();

    /** 为指定数据源建立采集通道（幂等：重复调用不应重复建连） */
    void start(CollectDatasource datasource) throws Exception;

    /** 停止并释放指定数据源的采集通道 */
    void stop(Long datasourceId);

    /** 判断指定数据源采集通道是否存活 */
    boolean running(Long datasourceId);
}
