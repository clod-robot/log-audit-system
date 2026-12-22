package com.audit.mapper;

import com.audit.entity.SavedSearch;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import java.util.List;

@Mapper
public interface SavedSearchMapper extends BaseMapper<SavedSearch> {
    List<SavedSearch> selectPage(@Param("offset") long offset, @Param("limit") long limit);
    long countAll();
}
