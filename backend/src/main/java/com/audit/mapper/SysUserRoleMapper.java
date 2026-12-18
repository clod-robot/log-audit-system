package com.audit.mapper;

import com.audit.entity.SysUserRole;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

import java.util.List;

@Mapper
public interface SysUserRoleMapper extends BaseMapper<SysUserRole> {

    /** 查询单个用户的角色关联 */
    List<SysUserRole> selectByUserId(@Param("userId") Long userId);

    /** 批量查询多个用户的角色关联（避免 N+1） */
    List<SysUserRole> selectByUserIds(@Param("userIds") List<Long> userIds);

    /** 删除用户全部角色关联（物理删除，表无 deleted 列） */
    int deleteByUserId(@Param("userId") Long userId);

    /** 删除某角色的全部关联（物理删除，表无 deleted 列） */
    int deleteByRoleCode(@Param("roleCode") String roleCode);
}
