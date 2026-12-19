package com.audit.search;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

/**
 * 检索引擎配置（前缀 audit.search）。
 *
 * <p>版本切换的唯一开关是 {@code engine}；ES 相关参数仅在 engine=elasticsearch 时使用。
 * 设计成单一配置类，两个版本共用同一份 application.yml，靠环境变量覆盖。</p>
 */
@Component
@ConfigurationProperties(prefix = "audit.search")
public class SearchProperties {

    /** 引擎：mysql（版本A，默认） / elasticsearch（版本B） */
    private String engine = "mysql";

    /** ES 连接地址（host:port），支持逗号分隔多个节点 */
    private String esHosts = "localhost:9200";
    /** ES scheme：http / https */
    private String esScheme = "http";
    /** ES 用户名（开启 xpack.security 时必填） */
    private String esUsername = "";
    /** ES 密码 */
    private String esPassword = "";
    /** ES 索引名（别名）：检索/写入统一走该别名，物理索引命名为 {别名}-{analyzer}-{时间戳} */
    private String esIndex = "audit-log-fulltext";
    /** ES 中文分词器：ngram（默认，无需插件）/ ik_smart / ik_max_word（后两者需 ES 安装 analysis-ik） */
    private String esAnalyzer = "ngram";
    /** ES 批量写批次大小 */
    private int esBulkSize = 500;
    /** ES 连接/ socket 超时（毫秒） */
    private int esTimeoutMs = 5000;
    /** ES 写入失败是否影响主流程：默认 false（异步尽力而为，失败仅告警） */
    private boolean esFailFast = false;
    /** 是否投递 audit-raw-* 原始通道：双版本默认关闭（版本A无ES，版本B用Java双写），
     *  仅当仍有外部 Logstash 等消费者时设为 true */
    private boolean rawChannelEnabled = false;

    public boolean isRawChannelEnabled() {
        return rawChannelEnabled;
    }

    public void setRawChannelEnabled(boolean rawChannelEnabled) {
        this.rawChannelEnabled = rawChannelEnabled;
    }

    public String getEngine() {
        return engine;
    }

    public void setEngine(String engine) {
        this.engine = engine;
    }

    public String getEsHosts() {
        return esHosts;
    }

    public void setEsHosts(String esHosts) {
        this.esHosts = esHosts;
    }

    public String getEsScheme() {
        return esScheme;
    }

    public void setEsScheme(String esScheme) {
        this.esScheme = esScheme;
    }

    public String getEsUsername() {
        return esUsername;
    }

    public void setEsUsername(String esUsername) {
        this.esUsername = esUsername;
    }

    public String getEsPassword() {
        return esPassword;
    }

    public void setEsPassword(String esPassword) {
        this.esPassword = esPassword;
    }

    public String getEsIndex() {
        return esIndex;
    }

    public void setEsIndex(String esIndex) {
        this.esIndex = esIndex;
    }

    public String getEsAnalyzer() {
        return esAnalyzer;
    }

    public void setEsAnalyzer(String esAnalyzer) {
        this.esAnalyzer = esAnalyzer;
    }

    public int getEsBulkSize() {
        return esBulkSize;
    }

    public void setEsBulkSize(int esBulkSize) {
        this.esBulkSize = esBulkSize;
    }

    public int getEsTimeoutMs() {
        return esTimeoutMs;
    }

    public void setEsTimeoutMs(int esTimeoutMs) {
        this.esTimeoutMs = esTimeoutMs;
    }

    public boolean isEsFailFast() {
        return esFailFast;
    }

    public void setEsFailFast(boolean esFailFast) {
        this.esFailFast = esFailFast;
    }

    public boolean isElasticsearch() {
        return "elasticsearch".equalsIgnoreCase(engine);
    }
}
