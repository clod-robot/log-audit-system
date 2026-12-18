package com.audit.mapper;

import com.audit.entity.SysRole;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

import java.util.List;

@Mapper
public interface SysRoleMapper extends BaseMapper<SysRole> {

    /** 按角色编码查询 */
    SysRole selectByRoleCode(@Param("roleCode") String roleCode);

    /** 全量角色列表（按角色编码升序） */
    List<SysRole> selectAllOrderedByCode();
}
