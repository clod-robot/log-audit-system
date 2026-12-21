package com.audit.mapper;

import com.audit.entity.AlertSuppression;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

import java.time.LocalDateTime;
import java.util.List;

/** 告警抑制规则 Mapper。 */
@Mapper
public interface AlertSuppressionMapper extends BaseMapper<AlertSuppression> {

    /** 生效中的抑制规则：启用、未删除、未过期 */
    List<AlertSuppression> selectActive(@Param("now") LocalDateTime now);

    /** 列表（可按启用状态过滤，最多返回 500 条） */
    List<AlertSuppression> listAll(@Param("enabled") Integer enabled);

    /** 累计抑制次数 +1 */
    int incrementSuppressed(@Param("id") Long id);
}
