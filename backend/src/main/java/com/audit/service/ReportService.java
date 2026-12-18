package com.audit.service;

import java.util.List;
import java.util.Map;

public interface ReportService {
    /** 可用报表模板（等保2.0等） */
    List<Map<String, Object>> templates();

    /** 生成合规报表数据 */
    Map<String, Object> generate(String templateCode, String startTime, String endTime);
}
