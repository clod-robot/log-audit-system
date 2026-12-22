package com.audit.mapper;

import com.audit.entity.IocHit;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

import java.util.List;

@Mapper
public interface IocHitMapper extends BaseMapper<IocHit> {

    /** 分页查询命中记录 */
    List<IocHit> searchPage(@Param("offset") long offset, @Param("limit") long limit,
                            @Param("iocType") String iocType, @Param("keyword") String keyword,
                            @Param("scope") com.audit.security.DataScopeHelper.Scope scope);

    /** 命中记录总数 */
    long countSearch(@Param("iocType") String iocType, @Param("keyword") String keyword,
                     @Param("scope") com.audit.security.DataScopeHelper.Scope scope);

    /** 近 N 条命中（大屏/统计） */
    List<IocHit> selectRecent(@Param("limit") int limit);

    /** 统计命中总数 / 提权数 / 去重数 */
    java.util.Map<String, Object> stats();

    /** 按 IOC 值统计 Top N */
    List<java.util.Map<String, Object>> topValues(@Param("limit") int limit);

    /** R2 回溯去重：同一 IOC + 同一事件是否已留痕 */
    long countByIocEvent(@Param("iocId") Long iocId, @Param("eventId") String eventId);

    /** R3 实体风险：时间窗内命中（按创建时间过滤，倒序） */
    List<IocHit> selectSince(@Param("from") java.time.LocalDateTime from, @Param("limit") int limit);

    /** 清理超过保留天数的命中记录（定时任务） */
    int purgeBefore(@Param("time") java.time.LocalDateTime time);
}
