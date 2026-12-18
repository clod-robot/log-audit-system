package com.audit.mapper;

import com.audit.entity.ClusterNode;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

import java.util.List;

@Mapper
public interface ClusterNodeMapper extends BaseMapper<ClusterNode> {

    /** 全量节点（按节点类型升序） */
    List<ClusterNode> selectAllOrderedByType();

    /** 按节点编码查询（编码唯一） */
    ClusterNode selectByNodeCode(@Param("nodeCode") String nodeCode);

    /** 在线节点列表 */
    List<ClusterNode> selectOnline();
}
