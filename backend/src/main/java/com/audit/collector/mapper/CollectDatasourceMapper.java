package com.audit.collector.mapper;

import com.audit.collector.entity.CollectDatasource;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

import java.time.LocalDateTime;
import java.util.List;

@Mapper
public interface CollectDatasourceMapper extends BaseMapper<CollectDatasource> {

    /** 指定协议下第一个启用的数据源 */
    CollectDatasource selectFirstEnabledByProtocol(@Param("protocol") String protocol);

    /** 按云账号 + 资源实例定位数据源（自动建源幂等判断） */
    CollectDatasource selectByAccountAndResourceId(@Param("cloudAccountId") Long cloudAccountId,
                                                   @Param("resourceId") String resourceId);

    /** 按协议 + 主机定位数据源（Syslog 首次上报自动登记幂等判断） */
    CollectDatasource selectByProtocolAndHost(@Param("protocol") String protocol, @Param("host") String host);

    /** 全部启用的数据源（生命周期编排） */
    List<CollectDatasource> selectEnabled();

    /** 启用的 HTTP 接入数据源（已配置令牌） */
    List<CollectDatasource> selectHttpEnabled();

    /** 分页查询（关键词匹配名称/主机/厂商/产品） */
    List<CollectDatasource> searchPage(@Param("keyword") String keyword,
                                       @Param("protocol") String protocol,
                                       @Param("enabled") Integer enabled,
                                       @Param("offset") long offset,
                                       @Param("limit") long limit);

    long countSearch(@Param("keyword") String keyword,
                     @Param("protocol") String protocol,
                     @Param("enabled") Integer enabled);

    /** 标记采集错误：累计错误数并记录最近错误 */
    int markError(@Param("id") Long id, @Param("error") String error);

    /** 累计采集条数并刷新心跳 */
    int accumulateCollected(@Param("id") Long id,
                            @Param("lastHeartbeat") LocalDateTime lastHeartbeat,
                            @Param("delta") long delta);
}
