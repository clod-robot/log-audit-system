package com.audit.collector.model;

/**
 * 采集协议（多源异构接入方式）
 * <p>
 * PASSIVE 表示“被动接收”：由全局服务端监听端口，数据源记录仅用于来源登记与白名单校验，
 * 不需要为每条数据源单独开线程；ACTIVE 表示由采集器主动拉取/连接。
 */
public enum CollectProtocol {

    SYSLOG_UDP("Syslog UDP", false, 5140, "网络设备/安全设备/主机标准日志外发"),
    SYSLOG_TCP("Syslog TCP", false, 5141, "Syslog 可靠传输（RFC6587 非透传帧）"),
    SYSLOG_TLS("Syslog TLS (RFC5425)", false, 601, "TLS 加密的 Syslog 可靠传输"),
    NETFLOW_UDP("NetFlow / IPFIX UDP", false, 2055, "NetFlow v5/v9 与最小 IPFIX 流记录采集"),
    SNMP_TRAP("SNMP Trap", false, 1162, "网络设备/安全设备 Trap 告警"),
    HTTP("HTTP 推送", false, 8090, "业务系统/中间件/自定义 SDK 推送"),
    JDBC("ODBC/JDBC 轮询", true, 3306, "数据库/中间件审计表增量拉取"),
    WMI("WMI", true, 5985, "Windows 主机事件日志/性能计数"),
    FTP("FTP 文件采集", true, 21, "设备离线日志文件拉取"),
    SFTP("SFTP 文件采集", true, 22, "加密文件通道日志拉取"),
    KAFKA("Kafka 订阅", true, 9092, "业务系统/自建消息队列日志订阅"),
    AGENT("Agent 代理", false, 8090, "内网主机/数据库 Agent 主动上报"),
    CLOUD_LOG("云产品日志", true, 443, "云平台日志服务（SLS/CLS/LTS）拉取");

    private final String label;
    private final boolean active;
    /** 默认端口：被动接收协议为平台监听端口，主动采集协议为对端常用端口 */
    private final int defaultPort;
    private final String usage;

    CollectProtocol(String label, boolean active, int defaultPort, String usage) {
        this.label = label;
        this.active = active;
        this.defaultPort = defaultPort;
        this.usage = usage;
    }

    public int defaultPort() {
        return defaultPort;
    }

    /** 接入方式：主动采集 / 被动接收 */
    public String accessMode() {
        return active ? "主动采集" : "被动接收";
    }

    /** 端口配置键（sys_config 覆盖值） */
    public String portConfigKey() {
        return "collect.protocol." + name() + ".port";
    }

    public String label() {
        return label;
    }

    /** true=主动采集（需要独立调度/连接）；false=被动接收（全局监听端口） */
    public boolean active() {
        return active;
    }

    public String usage() {
        return usage;
    }

    public static CollectProtocol of(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        String v = value.trim().toUpperCase();
        for (CollectProtocol p : values()) {
            if (p.name().equals(v)) {
                return p;
            }
        }
        return null;
    }
}
