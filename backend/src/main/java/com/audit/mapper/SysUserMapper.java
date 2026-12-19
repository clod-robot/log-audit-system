package com.audit.mapper;

import com.audit.entity.SysUser;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

import java.time.LocalDateTime;
import java.util.List;

@Mapper
public interface SysUserMapper extends BaseMapper<SysUser> {

    /** 按用户名查询（用户名唯一） */
    SysUser selectByUsername(@Param("username") String username);

    /** 全量用户列表（按用户名升序） */
    List<SysUser> selectAllOrderedByUsername();

    /** 更新密码哈希与生命周期标记（改密/重置密码专用） */
    int updatePassword(@Param("id") Long id,
                       @Param("password") String password,
                       @Param("mustChange") Integer mustChange,
                       @Param("updateTime") LocalDateTime updateTime);

    /** 查询 MFA 凭证（密钥/恢复码/开关），仅认证流程内部调用，禁止下发前端 */
    SysUser selectMfaByUsername(@Param("username") String username);

    /** 更新 MFA 凭证（绑定/启用/解绑） */
    int updateMfa(@Param("id") Long id,
                  @Param("mfaEnabled") Integer mfaEnabled,
                  @Param("mfaSecret") String mfaSecret,
                  @Param("mfaRecoveryHash") String mfaRecoveryHash);

    /** 核销单个恢复码：原子更新恢复码摘要集合 */
    int updateRecoveryHash(@Param("id") Long id, @Param("hash") String hash);
}
