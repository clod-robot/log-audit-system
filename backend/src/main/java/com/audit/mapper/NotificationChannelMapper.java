package com.audit.mapper;

import com.audit.entity.NotificationChannel;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;

import java.util.List;

@Mapper
public interface NotificationChannelMapper extends BaseMapper<NotificationChannel> {

    /** 全部通知渠道（按创建时间倒序） */
    List<NotificationChannel> selectAllOrderByCreateTimeDesc();

    /** 已启用的通知渠道 */
    List<NotificationChannel> selectEnabled();

    /** 渠道总数 */
    long countAll();
}
