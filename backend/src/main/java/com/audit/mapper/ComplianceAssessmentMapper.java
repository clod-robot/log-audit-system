package com.audit.mapper;

import com.audit.entity.ComplianceAssessment;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import java.util.List;
import org.apache.ibatis.annotations.Param;

@Mapper
public interface ComplianceAssessmentMapper extends BaseMapper<ComplianceAssessment> {

    /** 最近一次评估快照 */
    ComplianceAssessment selectLatest(@Param("standardCode") String standardCode);

    /** 评估历史（按创建时间倒序，最多 limit 条） */
    List<ComplianceAssessment> selectHistory(@Param("standardCode") String standardCode,
                                             @Param("limit") int limit);
}
