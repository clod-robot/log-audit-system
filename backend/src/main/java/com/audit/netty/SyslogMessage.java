package com.audit.netty;

import lombok.Data;
import java.time.LocalDateTime;

/**
 * 标准化后的日志消息模型（统一 5000+ 种日志格式为统一结构）
 */
@Data
public class SyslogMessage {
    /** 客户端来源IP */
    private String clientIp;

    /** 协议 UDP/TCP */
    private String transport;

    /** 解析出的日志时间 */
    private LocalDateTime logTime;

    /** facility 设备设施 */
    private Integer facility;

    /** severity 严重级别 0-7 */
    private Integer severity;

    /** 厂商/品牌 */
    private String vendor;

    /** 主机名 */
    private String hostName;

    /** 程序名 */
    private String program;

    /** 进程ID */
    private String processId;

    /** 用户名 */
    private String userName;

    /** 源IP */
    private String sourceIp;

    /** 目的IP */
    private String destIp;

    /** 事件分类 */
    private String eventCategory;

    /** 消息正文 */
    private String message;

    /** 原始报文 */
    private String rawMessage;

    /** 日志类型 */
    private String logType = "syslog";

    /** 威胁等级映射 1-5 */
    private Integer threatLevel;
}
