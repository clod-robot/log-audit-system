package com.audit.mapper;

import com.audit.entity.ForensicQuery;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

import java.util.List;

@Mapper
public interface ForensicQueryMapper extends BaseMapper<ForensicQuery> {

    /** 检索历史分页（按创建时间倒序） */
    List<ForensicQuery> selectPage(@Param("offset") long offset, @Param("limit") long limit);

    /** 检索历史总数 */
    long countAll();
}
