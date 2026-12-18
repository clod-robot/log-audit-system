package com.audit.service;

import com.audit.common.PageResult;
import com.audit.entity.AlertEvent;
import java.util.Map;

public interface AlertService {
    void createAlert(AlertEvent alert);

    PageResult<AlertEvent> page(Map<String, Object> query, long page, long size);

    /** 处置告警，返回是否命中记录 */
    boolean handle(Long id, Integer status, String handleBy, String remark);

    /** 告警统计（按等级/类型） */
    Map<String, Object> statistics();
}
