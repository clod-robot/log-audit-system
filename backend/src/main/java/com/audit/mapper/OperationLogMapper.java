package com.audit.mapper;

import com.audit.entity.OperationLog;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

import java.util.List;

/**
 * 操作日志 Mapper（仅追加与查询，故意不提供删除/更新——审计记录不可篡改）
 */
@Mapper
public interface OperationLogMapper {

    int insert(OperationLog log);

    /** 批量插入（操作日志后台批量写，调用方补齐 id） */
    int insertBatch(@Param("list") List<OperationLog> list);

    /** 分页检索（按操作人/方法/关键字/时间范围/结果过滤） */
    List<OperationLog> searchPage(@Param("username") String username,
                                  @Param("httpMethod") String httpMethod,
                                  @Param("keyword") String keyword,
                                  @Param("startTime") String startTime,
                                  @Param("endTime") String endTime,
                                  @Param("success") Integer success,
                                  @Param("offset") long offset,
                                  @Param("limit") int limit);

    long countSearch(@Param("username") String username,
                     @Param("httpMethod") String httpMethod,
                     @Param("keyword") String keyword,
                     @Param("startTime") String startTime,
                     @Param("endTime") String endTime,
                     @Param("success") Integer success);

    /** 近 N 天操作量（审计管理员监督概览） */
    long countSince(@Param("from") String from);
}
