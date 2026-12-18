package com.audit.mapper;

import com.audit.entity.SysUser;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

import java.util.List;

@Mapper
public interface SysUserMapper extends BaseMapper<SysUser> {

    /** 按用户名查询（用户名唯一） */
    SysUser selectByUsername(@Param("username") String username);

    /** 全量用户列表（按用户名升序） */
    List<SysUser> selectAllOrderedByUsername();
}
