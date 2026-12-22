package com.audit.mapper;

import com.audit.entity.SoarApprovalSla;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

@Mapper
public interface SoarApprovalSlaMapper extends BaseMapper<SoarApprovalSla> {

    SoarApprovalSla selectByApprovalId(@Param("approvalId") Long approvalId);
}
