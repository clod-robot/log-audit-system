package com.audit.search;

import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;
import org.springframework.validation.annotation.Validated;

/**
 * 检索引擎配置（前缀 audit.search）。
 *
 * <p>版本切换的唯一开关是 {@code engine}；ES 相关参数仅在 engine=elasticsearch 时使用。
 * 设计成单一配置类，两个版本共用同一份 application.yml，靠环境变量覆盖。</p>
 */
@Validated
@Component
@ConfigurationProperties(prefix = "audit.search")
public class SearchProperties {

    /** 引擎：mysql（版本A，默认） / elasticsearch（版本B） */
    @NotBlank(message = "audit.search.engine 不能为空")
    @Pattern(regexp = "(?i)^(mysql|elasticsearch)$", message = "audit.search.engine 仅支持 mysql / elasticsearch")
    private String engine = "mysql";

    /** ES 连接地址（host:port），支持逗号分隔多个节点 */
    @NotBlank(message = "audit.search.es-hosts 不能为空")
    private String esHosts = "localhost:9200";
    /** ES scheme：http / https */
    @Pattern(regexp = "(?i)^(http|https)$", message = "audit.search.es-scheme 仅支持 http / https")
    private String esScheme = "http";
    /** ES 用户名（开启 xpack.security 时必填） */
    private String esUsername = "";
    /** ES 密码 */
    private String esPassword = "";
    /** ES 索引名（别名）：检索/写入统一走该别名，物理索引命名为 {别名}-{analyzer}-{时间戳} */
    @NotBlank(message = "audit.search.es-index 不能为空")
    private String esIndex = "audit-log-fulltext";
    /** ES 中文分词器：ngram（默认，无需插件）/ ik_smart / ik_max_word（后两者需 ES 安装 analysis-ik） */
    @Pattern(regexp = "(?i)^(ngram|ik_smart|ik_max_word)$", message = "audit.search.es-analyzer 仅支持 ngram / ik_smart / ik_max_word")
    private String esAnalyzer = "ngram";
    /** ES 批量写批次大小 */
    @Min(value = 1, message = "audit.search.es-bulk-size 必须 >= 1")
    @Max(value = 10000, message = "audit.search.es-bulk-size 不能超过 10000")
    private int esBulkSize = 500;
    /** ES 连接/ socket 超时（毫秒） */
    @Min(value = 100, message = "audit.search.es-timeout-ms 必须 >= 100")
    @Max(value = 600000, message = "audit.search.es-timeout-ms 不能超过 600000")
    private int esTimeoutMs = 5000;
    /** ES 写入失败是否影响主流程：默认 false（异步尽力而为，失败仅告警） */
    private boolean esFailFast = false;

    // ===== OPT-C5：ES 写入调优（重试 / 并发上限 / 压缩） =====
    /** bulk 失败重试次数（含 HTTP 429/5xx 与网络异常），0=不重试 */
    @Min(value = 0, message = "audit.search.es-bulk-retries 不能为负数")
    @Max(value = 10, message = "audit.search.es-bulk-retries 不能超过 10")
    private int esBulkRetries = 3;
    /** 重试退避基数（毫秒），按 2^n 指数退避，单次上限 5000ms */
    @Min(value = 1, message = "audit.search.es-bulk-retry-backoff-ms 必须 >= 1")
    @Max(value = 60000, message = "audit.search.es-bulk-retry-backoff-ms 不能超过 60000")
    private int esBulkRetryBackoffMs = 200;
    /** 并发 bulk 请求上限（信号量），防止写线程无界打爆 ES */
    @Min(value = 1, message = "audit.search.es-bulk-concurrency 必须 >= 1")
    @Max(value = 64, message = "audit.search.es-bulk-concurrency 不能超过 64")
    private int esBulkConcurrency = 4;
    /** OPT-E4：等待 bulk 并发许可的最长时间（毫秒）。与请求超时分离：突发流量下写任务排队不应被误判为失败 */
    @Min(value = 100, message = "audit.search.es-bulk-queue-wait-ms 必须 >= 100")
    @Max(value = 600000, message = "audit.search.es-bulk-queue-wait-ms 不能超过 600000")
    private int esBulkQueueWaitMs = 60000;
    /** bulk 请求体 gzip 压缩（跨机部署降低网络开销；本机 ES 可保持 false） */
    private boolean esBulkCompress = false;
    /** OPT-E3：单个 bulk 请求体字节上限（除条数外再按字节切分，防止大报文长尾） */
    @Min(value = 1024, message = "audit.search.es-bulk-max-bytes 必须 >= 1024")
    @Max(value = 104857600, message = "audit.search.es-bulk-max-bytes 不能超过 104857600")
    private int esBulkMaxBytes = 5 * 1024 * 1024;

    // ===== OPT-E1：写索引侧 settings（新建索引生效；旧索引需重建/手工改 settings） =====
    /** 写索引刷新间隔：默认 10s（ES 默认 1s，每秒一次 refresh 制造大量小 segment）；"-1" 关闭自动刷新 */
    @Pattern(regexp = "^-1$|^\\d+(ms|s|m)$", message = "audit.search.es-refresh-interval 仅支持 -1 或 数字+ms/s/m")
    private String esRefreshInterval = "10s";
    /** translog 落盘策略：request（每次 bulk fsync，最安全）/ async（周期 fsync；MySQL 权威源可重建 ES） */
    @Pattern(regexp = "(?i)^(request|async)$", message = "audit.search.es-translog-durability 仅支持 request / async")
    private String esTranslogDurability = "async";
    /** async 模式 translog fsync 周期 */
    @Pattern(regexp = "^\\d+(ms|s)$", message = "audit.search.es-translog-sync-interval 仅支持 数字+ms/s")
    private String esTranslogSyncInterval = "5s";
    /** 单索引后台 merge 线程数（共享机器上压低后台合并抢 CPU/IO） */
    @Min(value = 1, message = "audit.search.es-merge-max-threads 必须 >= 1")
    @Max(value = 16, message = "audit.search.es-merge-max-threads 不能超过 16")
    private int esMergeMaxThreads = 1;
    /** 是否投递 audit-raw-* 原始通道：双版本默认关闭（版本A无ES，版本B用Java双写），
     *  仅当仍有外部 Logstash 等消费者时设为 true */
    private boolean rawChannelEnabled = false;

    // ===== P1 单节点保守配置：按周索引 + 分片/副本 + ILM =====
    /** 每个周索引的主分片数。单节点保守默认 3（每周约 133GB / 3 ≈ 44GB/片，落在 ES 推荐 30~50GB） */
    @Min(value = 1, message = "audit.search.es-shards 必须 >= 1")
    @Max(value = 1024, message = "audit.search.es-shards 不能超过 1024")
    private int esShards = 3;
    /** 副本数。单节点无副本意义，默认 0；多节点可设 1 做高可用（磁盘翻倍） */
    @Min(value = 0, message = "audit.search.es-replicas 不能为负数")
    @Max(value = 100, message = "audit.search.es-replicas 不能超过 100")
    private int esReplicas = 0;
    /** 索引粒度：week（默认，52 索引/年）/ month（12 索引/年）。仅影响新建索引命名 */
    @Pattern(regexp = "(?i)^(week|month)$", message = "audit.search.es-index-granularity 仅支持 week / month")
    private String esIndexGranularity = "week";
    /** 日志保留天数，交给 ILM delete 阶段按索引创建时间清理；默认 365（合规 ≥180 天） */
    @Min(value = 1, message = "audit.search.es-retention-days 必须 >= 1")
    @Max(value = 36500, message = "audit.search.es-retention-days 不能超过 36500")
    private int esRetentionDays = 365;
    /** 是否创建并绑定 ILM 生命周期策略（hot + delete 两阶段，单节点不做跨介质 allocate） */
    private boolean esIlmEnabled = true;

    /** 全量重建（/reindex）时是否从归档回灌历史数据：默认 true。
     *  关闭则只从 MySQL 短留期回灌（历史归档数据不会进入新索引）。 */
    private boolean esReplayArchives = true;

    // ===== R1 检索吞吐与索引治理 =====
    /** 是否按查询时间范围裁剪候选周索引（true 时只查询命中周索引；false 回退整别名，一键回滚） */
    private boolean esPruneIndices = true;
    /** 单次检索精确统计总数上限（ES track_total_hits）：防止亿级范围做全量计数 */
    @Min(value = 1, message = "audit.search.es-track-total-hits 必须 >= 1")
    @Max(value = 100000000, message = "audit.search.es-track-total-hits 不能超过 100000000")
    private int esTrackTotalHits = 10000;
    /** 深分页保护窗口（from+size 上限），对齐 ES index.max_result_window 默认 10000 */
    @Min(value = 1, message = "audit.search.es-max-result-window 必须 >= 1")
    @Max(value = 1000000, message = "audit.search.es-max-result-window 不能超过 1000000")
    private int esMaxResultWindow = 10000;
    /** 慢查询阈值（毫秒）：超过则计入 slow 指标并打 WARN 日志 */
    @Min(value = 1, message = "audit.search.es-slow-query-ms 必须 >= 1")
    @Max(value = 600000, message = "audit.search.es-slow-query-ms 不能超过 600000")
    private long esSlowQueryMs = 1000;
    /** 新建索引 mapping 字段数上限（index.mapping.total_fields.limit），防字段爆炸 */
    @Min(value = 1, message = "audit.search.es-total-fields-limit 必须 >= 1")
    @Max(value = 10000, message = "audit.search.es-total-fields-limit 不能超过 10000")
    private int esTotalFieldsLimit = 200;
    /** 新建索引 ES 侧 search slowlog 阈值（index.search.slowlog.threshold.query.warn） */
    @Pattern(regexp = "^\\d+(ms|s|m|h|d)?$", message = "audit.search.es-slowlog-query-warn 格式应为 数字+ms/s/m/h/d")
    private String esSlowlogQueryWarn = "2s";

    public boolean isEsPruneIndices() {
        return esPruneIndices;
    }

    public void setEsPruneIndices(boolean esPruneIndices) {
        this.esPruneIndices = esPruneIndices;
    }

    public int getEsTrackTotalHits() {
        return esTrackTotalHits;
    }

    public void setEsTrackTotalHits(int esTrackTotalHits) {
        this.esTrackTotalHits = esTrackTotalHits;
    }

    public int getEsMaxResultWindow() {
        return esMaxResultWindow;
    }

    public void setEsMaxResultWindow(int esMaxResultWindow) {
        this.esMaxResultWindow = esMaxResultWindow;
    }

    public long getEsSlowQueryMs() {
        return esSlowQueryMs;
    }

    public void setEsSlowQueryMs(long esSlowQueryMs) {
        this.esSlowQueryMs = esSlowQueryMs;
    }

    public int getEsTotalFieldsLimit() {
        return esTotalFieldsLimit;
    }

    public void setEsTotalFieldsLimit(int esTotalFieldsLimit) {
        this.esTotalFieldsLimit = esTotalFieldsLimit;
    }

    public String getEsSlowlogQueryWarn() {
        return esSlowlogQueryWarn;
    }

    public void setEsSlowlogQueryWarn(String esSlowlogQueryWarn) {
        this.esSlowlogQueryWarn = esSlowlogQueryWarn;
    }

    public boolean isEsReplayArchives() {
        return esReplayArchives;
    }

    public void setEsReplayArchives(boolean esReplayArchives) {
        this.esReplayArchives = esReplayArchives;
    }

    public boolean isRawChannelEnabled() {
        return rawChannelEnabled;
    }

    public void setRawChannelEnabled(boolean rawChannelEnabled) {
        this.rawChannelEnabled = rawChannelEnabled;
    }

    public int getEsShards() {
        return esShards;
    }

    public void setEsShards(int esShards) {
        this.esShards = esShards;
    }

    public int getEsReplicas() {
        return esReplicas;
    }

    public void setEsReplicas(int esReplicas) {
        this.esReplicas = esReplicas;
    }

    public String getEsIndexGranularity() {
        return esIndexGranularity;
    }

    public void setEsIndexGranularity(String esIndexGranularity) {
        this.esIndexGranularity = esIndexGranularity;
    }

    public int getEsRetentionDays() {
        return esRetentionDays;
    }

    public void setEsRetentionDays(int esRetentionDays) {
        this.esRetentionDays = esRetentionDays;
    }

    public boolean isEsIlmEnabled() {
        return esIlmEnabled;
    }

    public void setEsIlmEnabled(boolean esIlmEnabled) {
        this.esIlmEnabled = esIlmEnabled;
    }

    /** 写别名：检索读别名覆盖全部周索引；写入只走写别名（指向当前周索引） */
    public String getEsWriteAlias() {
        return esIndex + "-write";
    }

    /** ILM 策略名（与索引别名绑定，便于多套系统共存） */
    public String getEsIlmPolicy() {
        return esIndex + "-ilm";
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

    public int getEsBulkRetries() {
        return esBulkRetries;
    }

    public void setEsBulkRetries(int esBulkRetries) {
        this.esBulkRetries = esBulkRetries;
    }

    public int getEsBulkRetryBackoffMs() {
        return esBulkRetryBackoffMs;
    }

    public void setEsBulkRetryBackoffMs(int esBulkRetryBackoffMs) {
        this.esBulkRetryBackoffMs = esBulkRetryBackoffMs;
    }

    public int getEsBulkConcurrency() {
        return esBulkConcurrency;
    }

    public void setEsBulkConcurrency(int esBulkConcurrency) {
        this.esBulkConcurrency = esBulkConcurrency;
    }

    public int getEsBulkQueueWaitMs() {
        return esBulkQueueWaitMs;
    }

    public void setEsBulkQueueWaitMs(int esBulkQueueWaitMs) {
        this.esBulkQueueWaitMs = esBulkQueueWaitMs;
    }

    public boolean isEsBulkCompress() {
        return esBulkCompress;
    }

    public void setEsBulkCompress(boolean esBulkCompress) {
        this.esBulkCompress = esBulkCompress;
    }

    public int getEsBulkMaxBytes() {
        return esBulkMaxBytes;
    }

    public void setEsBulkMaxBytes(int esBulkMaxBytes) {
        this.esBulkMaxBytes = esBulkMaxBytes;
    }

    public String getEsRefreshInterval() {
        return esRefreshInterval;
    }

    public void setEsRefreshInterval(String esRefreshInterval) {
        this.esRefreshInterval = esRefreshInterval;
    }

    public String getEsTranslogDurability() {
        return esTranslogDurability;
    }

    public void setEsTranslogDurability(String esTranslogDurability) {
        this.esTranslogDurability = esTranslogDurability;
    }

    public String getEsTranslogSyncInterval() {
        return esTranslogSyncInterval;
    }

    public void setEsTranslogSyncInterval(String esTranslogSyncInterval) {
        this.esTranslogSyncInterval = esTranslogSyncInterval;
    }

    public int getEsMergeMaxThreads() {
        return esMergeMaxThreads;
    }

    public void setEsMergeMaxThreads(int esMergeMaxThreads) {
        this.esMergeMaxThreads = esMergeMaxThreads;
    }


    // ===== R5 类 SPL 管道与定时检索 =====
    /** 管道语句最大字符数 */
    @Min(value = 1, message = "audit.search.pipe-max-length 必须 >= 1")
    @Max(value = 1000000, message = "audit.search.pipe-max-length 不能超过 1000000")
    private int pipeMaxLength = 4000;
    /** 管道最大段数 */
    @Min(value = 1, message = "audit.search.pipe-max-stages 必须 >= 1")
    @Max(value = 100, message = "audit.search.pipe-max-stages 不能超过 100")
    private int pipeMaxStages = 8;
    /** 单次管道扫描/分组的最大行数 */
    @Min(value = 1, message = "audit.search.pipe-max-rows 必须 >= 1")
    @Max(value = 1000000, message = "audit.search.pipe-max-rows 不能超过 1000000")
    private int pipeMaxRows = 1000;
    /** 单次管道最大时间范围（天）；未传时间时按该天数回溯 */
    @Min(value = 1, message = "audit.search.pipe-max-range-days 必须 >= 1")
    @Max(value = 3650, message = "audit.search.pipe-max-range-days 不能超过 3650")
    private int pipeMaxRangeDays = 90;
    /** 定时检索扫描开关（仅 web 进程生效） */
    private boolean scheduleEnabled = true;
    /** 定时检索轮询间隔（毫秒） */
    @Min(value = 100, message = "audit.search.schedule.poll-ms 必须 >= 100")
    @Max(value = 3600000, message = "audit.search.schedule.poll-ms 不能超过 3600000")
    private long schedulePollMs = 30000;
    /** REL-06：定时检索执行留痕保留天数（<=0 不清理） */
    @Min(value = 0, message = "audit.search.schedule-run-retention-days 不能为负数")
    @Max(value = 36500, message = "audit.search.schedule-run-retention-days 不能超过 36500")
    private int scheduleRunRetentionDays = 90;

    public int getPipeMaxLength() { return pipeMaxLength; }
    public void setPipeMaxLength(int pipeMaxLength) { this.pipeMaxLength = pipeMaxLength; }
    public int getPipeMaxStages() { return pipeMaxStages; }
    public void setPipeMaxStages(int pipeMaxStages) { this.pipeMaxStages = pipeMaxStages; }
    public int getPipeMaxRows() { return pipeMaxRows; }
    public void setPipeMaxRows(int pipeMaxRows) { this.pipeMaxRows = pipeMaxRows; }
    public int getPipeMaxRangeDays() { return pipeMaxRangeDays; }
    public void setPipeMaxRangeDays(int pipeMaxRangeDays) { this.pipeMaxRangeDays = pipeMaxRangeDays; }
    public boolean isScheduleEnabled() { return scheduleEnabled; }
    public void setScheduleEnabled(boolean scheduleEnabled) { this.scheduleEnabled = scheduleEnabled; }
    public long getSchedulePollMs() { return schedulePollMs; }
    public void setSchedulePollMs(long schedulePollMs) { this.schedulePollMs = schedulePollMs; }
    public int getScheduleRunRetentionDays() { return scheduleRunRetentionDays; }
    public void setScheduleRunRetentionDays(int scheduleRunRetentionDays) { this.scheduleRunRetentionDays = scheduleRunRetentionDays; }

    public boolean isElasticsearch() {
        return "elasticsearch".equalsIgnoreCase(engine);
    }
}
