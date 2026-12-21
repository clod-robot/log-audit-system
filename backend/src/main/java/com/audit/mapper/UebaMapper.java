package com.audit.mapper;

import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

/**
 * UEBA 训练 SQL（R3）：按时间窗从 audit_log 聚合建模所需统计。
 * 所有查询均按 log_time 区间过滤，限定列聚合后返回少量行。
 */
@Mapper
public interface UebaMapper {

    /** 用户日操作量：k=user, d=日期, c=条数 */
    List<Map<String, Object>> userDailyCounts(@Param("from") LocalDateTime from,
                                              @Param("to") LocalDateTime to);

    /** 用户每小时段日操作量（季节基线用）：k=user, h=小时(0-23), d=日期, c=条数 */
    List<Map<String, Object>> userHourlyDailyCounts(@Param("from") LocalDateTime from,
                                                    @Param("to") LocalDateTime to);

    /** 用户→主机首次/出现统计：a=user, b=host, first_time, c=条数 */
    List<Map<String, Object>> userHostPairs(@Param("from") LocalDateTime from,
                                            @Param("to") LocalDateTime to);

    /** 用户→来源 IP 统计：a=user, b=ip, first_time, c=条数 */
    List<Map<String, Object>> userIpPairs(@Param("from") LocalDateTime from,
                                          @Param("to") LocalDateTime to);

    /** 主机×进程统计：a=host, b=进程名(extra_json.process 系列字段，缺失回退 event_name), c=条数 */
    List<Map<String, Object>> hostProcessCounts(@Param("from") LocalDateTime from,
                                                @Param("to") LocalDateTime to);

    /** 主机×目的端口统计：a=host, b=端口字符串, c=条数 */
    List<Map<String, Object>> hostPortCounts(@Param("from") LocalDateTime from,
                                             @Param("to") LocalDateTime to);
}
