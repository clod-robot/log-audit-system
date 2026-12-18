package com.audit.service.impl;

import com.audit.common.PageResult;
import com.audit.analyze.response.ResponseOrchestrator;
import com.audit.entity.AlertEvent;
import com.audit.mapper.AlertEventMapper;
import com.audit.notify.NotificationDispatcher;
import com.audit.query.AlertEventQuery;
import com.audit.security.DataScopeHelper;
import com.audit.service.AlertService;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.util.*;

@Service
@RequiredArgsConstructor
public class AlertServiceImpl implements AlertService {

    private final AlertEventMapper alertEventMapper;
    private final NotificationDispatcher notificationDispatcher;
    private final ResponseOrchestrator responseOrchestrator;
    /** 分级分权数据面：SELF 范围仅可见与己账号相关的告警 */
    private final DataScopeHelper dataScopeHelper;

    @Override
    public void createAlert(AlertEvent alert) {
        alertEventMapper.insert(alert);
        // 多渠道通知分发（站内消息必达，邮件/短信/Webhook 异步尽力而为）
        try {
            notificationDispatcher.onAlert(alert);
        } catch (Exception ignored) {
        }
        // 响应联动：防火墙/EDR 自动处置（策略配置后生效，异步执行）
        try {
            responseOrchestrator.onAlert(alert);
        } catch (Exception ignored) {
        }
    }

    @Override
    public PageResult<AlertEvent> page(Map<String, Object> query, long page, long size) {
        AlertEventQuery q = new AlertEventQuery();
        // 分级分权数据面：SELF 仅可见与自己账号相关的告警，NODE 无归属列时默认拒绝
        q.scope = dataScopeHelper.current();
        String keyword = str(query.get("keyword"));
        if (keyword != null && !keyword.isBlank()) {
            q.keyword = keyword.length() > 128 ? keyword.substring(0, 128) : keyword;
        }
        // 未填写的筛选项会以空字符串提交，按“未提供”处理（否则会拼出 = '' 查不到数据）
        q.threatLevel = blank(query.get("threatLevel")) ? null : num(query.get("threatLevel"));
        q.status = blank(query.get("status")) ? null : num(query.get("status"));
        q.alertType = nz(query.get("alertType"));
        q.offset = Math.max(0, (page - 1) * size);
        q.limit = size;
        long total = alertEventMapper.countSearch(q);
        List<AlertEvent> records = total == 0 ? List.of() : alertEventMapper.search(q);
        return PageResult.of(records, total, page, size);
    }

    @Override
    public boolean handle(Long id, Integer status, String handleBy, String remark) {
        // 处置前必须校验当前用户对该告警的可见范围，防止通过枚举 id 处置越权数据
        AlertEventQuery visible = new AlertEventQuery();
        visible.id = id;
        visible.scope = dataScopeHelper.current();
        if (id == null || alertEventMapper.searchByIdScoped(visible) == null) {
            return false;
        }
        AlertEvent a = new AlertEvent();
        a.setId(id);
        a.setStatus(status);
        a.setHandleBy(handleBy);
        a.setHandleRemark(remark);
        alertEventMapper.updateById(a);
        return true;
    }

    @Override
    public Map<String, Object> statistics() {
        Map<String, Object> result = new HashMap<>();
        // 统计同样必须带数据范围，否则普通用户可从统计值推断全量告警规模
        AlertEventQuery q = new AlertEventQuery();
        q.scope = dataScopeHelper.current();
        result.put("byLevel", alertEventMapper.countByLevelScoped(q));

        AlertEventQuery totalQ = new AlertEventQuery();
        totalQ.scope = dataScopeHelper.current();
        result.put("total", alertEventMapper.countAll(totalQ));

        AlertEventQuery pendingQ = new AlertEventQuery();
        pendingQ.scope = dataScopeHelper.current();
        pendingQ.status = 0;
        result.put("pending", alertEventMapper.countByStatus(pendingQ));
        return result;
    }

    private static String str(Object o) { return o == null ? null : String.valueOf(o); }

    private static String nz(Object o) {
        if (o == null) return null;
        String s = String.valueOf(o).trim();
        return s.isEmpty() ? null : s;
    }

    private static boolean blank(Object o) {
        return o == null || String.valueOf(o).isBlank();
    }

    private static Integer num(Object o) {
        if (o == null) return null;
        try { return Integer.valueOf(String.valueOf(o)); } catch (Exception e) { return null; }
    }
}
