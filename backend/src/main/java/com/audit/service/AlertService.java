package com.audit.service;

import com.audit.common.PageResult;
import com.audit.entity.AlertEvent;
import java.util.List;
import java.util.Map;

public interface AlertService {
    void createAlert(AlertEvent alert);

    PageResult<AlertEvent> page(Map<String, Object> query, long page, long size);

    /** 处置告警，返回是否命中记录 */
    boolean handle(Long id, Integer status, String handleBy, String remark);

    /** 告警统计（按等级/类型） */
    Map<String, Object> statistics();

    /**
     * 人工反馈告警真伪（R2 误报治理）。
     *
     * @param verdict TRUE_POSITIVE 真报 / FALSE_POSITIVE 误报（误报同时把未处置告警置为已忽略）
     * @return false 表示告警不存在或不在当前用户数据范围内
     */
    boolean feedback(Long id, String verdict, String operator, String remark);

    /** 误报治理总览（窗口内：告警量、真报、误报、误报率、MTTD、MTTR、事件与抑制概况） */
    Map<String, Object> governanceOverview(Integer days);

    /** 按规则统计误报率（TOP 规则，按告警总量倒序） */
    List<Map<String, Object>> governanceRules(Integer days, Integer limit);
}
