package com.audit.mapper;

import org.apache.ibatis.annotations.Delete;
import org.apache.ibatis.annotations.Insert;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;

import java.time.LocalDateTime;
import java.util.List;

/**
 * 用户历史密码哈希表（BCrypt 哈希）。用于「新密码不得与最近 N 次历史密码相同」。
 */
@Mapper
public interface SysUserPasswordHistoryMapper {

    @Insert("INSERT INTO sys_user_password_history (id, user_id, password_hash, create_time) "
            + "VALUES (#{id}, #{userId}, #{passwordHash}, #{createTime})")
    int insert(@Param("id") Long id,
               @Param("userId") Long userId,
               @Param("passwordHash") String passwordHash,
               @Param("createTime") LocalDateTime createTime);

    /** 最近 N 条历史密码哈希（按时间倒序） */
    @Select("SELECT password_hash FROM sys_user_password_history "
            + "WHERE user_id = #{userId} ORDER BY create_time DESC, id DESC LIMIT #{limit}")
    List<String> selectRecentHashes(@Param("userId") Long userId, @Param("limit") int limit);

    /** 只保留最近 keep 条，避免历史表无限增长（MySQL 需要通过派生表规避同表子查询限制） */
    @Delete("DELETE FROM sys_user_password_history WHERE user_id = #{userId} AND id NOT IN "
            + "(SELECT id FROM (SELECT id FROM sys_user_password_history WHERE user_id = #{userId} "
            + "ORDER BY create_time DESC, id DESC LIMIT #{keep}) t)")
    int trim(@Param("userId") Long userId, @Param("keep") int keep);
}
