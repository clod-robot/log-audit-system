package com.audit.mapper;

import com.audit.entity.ThreatIoc;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

import java.util.Collection;
import java.util.List;

@Mapper
public interface ThreatIocMapper extends BaseMapper<ThreatIoc> {

    /** 按类型+值精确查询单条（归一化后，存活且启用） */
    ThreatIoc selectByTypeValue(@Param("iocType") String iocType, @Param("iocValue") String iocValue);

    /** 批量精确查询（命中匹配用），只取启用且未过期 */
    List<ThreatIoc> selectByValues(@Param("iocType") String iocType, @Param("values") Collection<String> values);

    /** 查询全部启用的域名后缀型 IOC（数量可控，加载到内存做后缀匹配） */
    List<ThreatIoc> selectDomains();

    /** 查询全部启用 IOC（匹配引擎启动时预热缓存） */
    List<ThreatIoc> selectAllEnabled();

    /** 幂等 upsert：唯一键冲突时更新置信度/严重度/来源/过期时间 */
    int upsert(ThreatIoc ioc);

    /** PERF-05：批量幂等 upsert（多行 VALUES + ON DUPLICATE KEY UPDATE），减少逐条往返 */
    int upsertBatch(@Param("list") List<ThreatIoc> iocs);

    /** 命中后累加计数并更新时间 */
    int incrementHit(@Param("id") Long id, @Param("time") java.time.LocalDateTime time);

    /** 组合条件分页 */
    List<ThreatIoc> searchPage(@Param("offset") long offset, @Param("limit") long limit,
                               @Param("iocType") String iocType, @Param("source") String source,
                               @Param("keyword") String keyword, @Param("enabled") Integer enabled);

    /** 组合条件总数 */
    long countSearch(@Param("iocType") String iocType, @Param("source") String source,
                     @Param("keyword") String keyword, @Param("enabled") Integer enabled);

    /** 删除指定来源的全部 IOC（重新拉取前的增量刷新用） */
    int deleteBySource(@Param("source") String source);

    /** 按类型统计条数 */
    List<java.util.Map<String, Object>> countByType();

    /** 按战术统计条数（ATT&CK 覆盖度） */
    List<java.util.Map<String, Object>> countByTactic();
}
