package com.audit.collector.model;

import com.audit.netty.SyslogMessage;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/**
 * 统一归一化日志事件：所有协议（Syslog/SNMP/HTTP/JDBC/WMI/FTP/Kafka/Agent/云日志）
 * 采集后都转换为该结构，再进入统一的批量入湖管道。
 */
@Data
@Builder(toBuilder = true)
@NoArgsConstructor
@AllArgsConstructor
public class NormalizedLogEvent {

    private static final DateTimeFormatter TS_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private String eventId;
    private LocalDateTime logTime;
    private String logType;
    private String vendor;
    private String product;
    private String model;
    private String eventName;
    private String eventCategory;
    private String sourceIp;
    private String destIp;
    private Integer sourcePort;
    private Integer destPort;
    private String protocol;
    private String userName;
    private String hostName;
    private Integer threatLevel;
    private Integer riskScore;
    private String message;
    private String rawMessage;
    private String geoCountry;
    private String geoCity;
    /** 采集来源（数据源名称/云实例ID/Agent ID），便于溯源与按源统计 */
    private String datasource;
    /** 原始扩展字段（结构化解析结果） */
    private Map<String, Object> attributes;
    /** 200+ 维度字典归一后的规范维度 */
    private Map<String, Object> dimensions;
    /** 命中的解析器名称（json/cef/leef/syslog/grok-xxx/dp-template/raw...） */
    private String parserName;
    /** 解析状态：PARSED / PARTIAL / UNRECOGNIZED */
    private String parseStatus;
    /** 不可篡改水印（WM1-xxxx），随事件落库用于取证比对 */
    private String watermark;

    /** 重复聚合计数：同一窗口内结构相同的日志累计条数（首条为 1） */
    private Integer repeatCount;
    /** 重复日志最近一次出现时间（首条等于 logTime） */
    private LocalDateTime lastTime;
    /** 是否为聚合器判定的重复项（true=复用 leader 事件 ID，落库时累加计数） */
    private boolean aggregateDuplicate;

    /** 转 MySQL 落库记录（字段名与 LogServiceImpl.saveNormalizedLog 约定一致） */
    public Map<String, Object> toRecord() {
        Map<String, Object> r = new LinkedHashMap<>();
        long now = System.currentTimeMillis();
        LocalDateTime t = logTime == null ? LocalDateTime.now() : logTime;
        String msg = message != null ? message : rawMessage;
        r.put("eventId", eventId == null ? UUID.randomUUID().toString().replace("-", "") : eventId);
        r.put("logType", logType);
        r.put("vendor", vendor);
        r.put("product", product);
        r.put("eventName", eventName);
        r.put("eventCategory", eventCategory);
        r.put("sourceIp", sourceIp);
        r.put("destIp", destIp);
        r.put("sourcePort", sourcePort);
        r.put("destPort", destPort);
        r.put("protocol", protocol);
        r.put("userName", userName);
        r.put("hostName", hostName);
        r.put("threatLevel", clamp(threatLevel, 1, 5));
        r.put("riskScore", clamp(riskScore, 0, 100));
        r.put("message", msg);
        r.put("rawMessage", rawMessage != null ? rawMessage : msg);
        r.put("geoCountry", geoCountry);
        r.put("geoCity", geoCity);
        r.put("logTime", t.atZone(ZoneId.systemDefault()).toInstant().toEpochMilli());
        r.put("repeatCount", repeatCount == null || repeatCount < 1 ? 1 : repeatCount);
        LocalDateTime last = lastTime == null ? t : lastTime;
        r.put("lastTime", last.atZone(ZoneId.systemDefault()).toInstant().toEpochMilli());
        r.put("aggregateDuplicate", aggregateDuplicate);
        r.put("fingerprint", fingerprint());
        r.put("datasource", datasource);
        r.put("parseStatus", parseStatus);
        r.put("parserName", parserName);
        r.put("watermark", watermark);
        r.put("dimensions", dimensions);
        return r;
    }

    /** 转 Kafka 原始通道（audit-raw-*）记录，snake_case 与 Logstash 管道约定一致 */
    public Map<String, Object> toRawMap() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("log_type", logType);
        m.put("timestamp", (logTime == null ? LocalDateTime.now() : logTime).format(TS_FMT));
        m.put("hostname", hostName);
        m.put("message", message);
        m.put("raw_message", rawMessage != null ? rawMessage : message);
        m.put("source_ip", sourceIp);
        m.put("dest_ip", destIp);
        m.put("source_port", sourcePort);
        m.put("dest_port", destPort);
        m.put("user_name", userName);
        m.put("event_name", eventName);
        m.put("event_category", eventCategory);
        m.put("vendor", vendor);
        m.put("product", product);
        m.put("model", model);
        m.put("protocol", protocol);
        m.put("threat_level", clamp(threatLevel, 1, 5));
        m.put("risk_score", clamp(riskScore, 0, 100));
        m.put("datasource", datasource);
        m.put("parse_status", parseStatus);
        m.put("parser_name", parserName);
        m.put("watermark", watermark);
        m.put("repeat_count", repeatCount == null || repeatCount < 1 ? 1 : repeatCount);
        if (lastTime != null) {
            m.put("last_time", lastTime.format(TS_FMT));
        }
        if (attributes != null && !attributes.isEmpty()) {
            m.put("attributes", attributes);
        }
        if (dimensions != null && !dimensions.isEmpty()) {
            m.put("dimensions", dimensions);
        }
        return m;
    }

    /** 供既有规则引擎复用（规则引擎以 SyslogMessage 为输入模型） */
    public SyslogMessage toSyslogMessage() {
        SyslogMessage m = new SyslogMessage();
        m.setClientIp(sourceIp);
        m.setTransport(protocol);
        m.setLogTime(logTime == null ? LocalDateTime.now() : logTime);
        m.setVendor(vendor);
        m.setHostName(hostName);
        m.setProgram(product);
        m.setUserName(userName);
        m.setSourceIp(sourceIp);
        m.setDestIp(destIp);
        m.setEventCategory(eventCategory);
        m.setMessage(message != null ? message : rawMessage);
        m.setRawMessage(rawMessage != null ? rawMessage : message);
        m.setLogType(logType == null ? "syslog" : logType);
        m.setThreatLevel(clamp(threatLevel, 1, 5));
        return m;
    }

    /** 稳定指纹：用于 Kafka 分区键与 ES 文档去重 */
    public String fingerprint() {
        String base = (rawMessage != null ? rawMessage : message) + "|" + sourceIp + "|" + hostName;
        return Integer.toHexString(base.hashCode()) + "-" + (datasource == null ? "unknown" : datasource);
    }

    private static Integer clamp(Integer v, int min, int max) {
        return v == null ? null : Math.max(min, Math.min(max, v));
    }
}
