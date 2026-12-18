package com.audit.mapper;

import com.audit.entity.NotificationMessage;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

import java.util.List;

@Mapper
public interface NotificationMessageMapper extends BaseMapper<NotificationMessage> {

    /** 批量插入（站内消息后台批量写，调用方补齐 id/create_time/deleted） */
    int insertBatch(@Param("list") List<NotificationMessage> list);

    /** 消息中心分页（状态 / 最低等级 / 标题或源IP 关键词） */
    List<NotificationMessage> searchPage(@Param("status") Integer status,
                                         @Param("minLevel") Integer minLevel,
                                         @Param("keyword") String keyword,
                                         @Param("offset") long offset,
                                         @Param("limit") long limit);

    long countSearch(@Param("status") Integer status,
                     @Param("minLevel") Integer minLevel,
                     @Param("keyword") String keyword);

    /** 全部未读标记为已读 */
    int markAllRead();

    /** 未读数量 */
    long countUnread();

    /** 消息总数 */
    long countAll();
}
