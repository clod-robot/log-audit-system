package com.audit.mybatis;

import java.io.Serializable;
import java.util.Collection;
import java.util.List;

/**
 * 自研 MyBatis 基础 Mapper 契约（不含任何 MyBatis-Plus 依赖）。
 *
 * <p>各实体的具体 SQL 全部写在 resources/mapper/*.xml 中，语句 id 与本接口方法名一一对应：
 * <ul>
 *   <li>insert —— 全字段动态插入</li>
 *   <li>updateById —— 按主键动态更新非空字段</li>
 *   <li>selectById —— 按主键查询（逻辑删除表自动过滤 deleted=0）</li>
 *   <li>deleteById —— 逻辑删除表执行 UPDATE deleted=1，物理表执行 DELETE</li>
 *   <li>selectBatchIds —— 批量按主键查询</li>
 * </ul>
 *
 * @param <T> 实体类型
 */
public interface BaseMapper<T> {

    int insert(T entity);

    int updateById(T entity);

    T selectById(Serializable id);

    int deleteById(Serializable id);

    List<T> selectBatchIds(Collection<? extends Serializable> idList);
}
