package com.audit.mapper;

import com.audit.entity.EventChain;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

import java.time.LocalDateTime;
import java.util.List;

@Mapper
public interface EventChainMapper extends BaseMapper<EventChain> {

    /** 链路唯一键存在性检查（幂等去重） */
    long countByChainKey(@Param("chainKey") String chainKey);

    /** 分页查询（按风险分+结束时间倒序，列表页不取 chain_json） */
    List<EventChain> selectPageChains(@Param("dimension") String dimension,
                                      @Param("minLevel") Integer minLevel,
                                      @Param("keyword") String keyword,
                                      @Param("offset") long offset,
                                      @Param("limit") long limit);

    /** 分页计数 */
    long countChains(@Param("dimension") String dimension,
                     @Param("minLevel") Integer minLevel,
                     @Param("keyword") String keyword);

    long countAll();

    /** 风险分 >= minRisk 的链路数 */
    long countByMinRisk(@Param("minRisk") int minRisk);

    /** 跨设备数 >= minDevices 的链路数 */
    long countByMinDevices(@Param("minDevices") int minDevices);

    /** 某时间点后新建的链路数 */
    long countCreatedSince(@Param("from") LocalDateTime from);
}
