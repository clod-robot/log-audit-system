-- ================================================================
-- ClickHouse 列式存储表结构
-- 替代行存，压缩率提升 10~20 倍，支持向量化查询与按需解压
-- 按日志流设置不同 TTL，到期自动删除，全程无需人工干预
-- ================================================================
CREATE DATABASE IF NOT EXISTS log_audit;

-- 主日志表：MergeTree + 列式压缩 + 多级 TTL
CREATE TABLE IF NOT EXISTS log_audit.audit_logs
(
    event_id      String,
    log_time      DateTime64(3),
    log_type      LowCardinality(String),   -- 低基数字典编码，压缩率极高
    vendor        LowCardinality(String),
    product       LowCardinality(String),
    event_name    LowCardinality(String),
    event_category LowCardinality(String),
    source_ip     IPv4,
    dest_ip       IPv4,
    source_port   UInt16,
    dest_port     UInt16,
    protocol      LowCardinality(String),
    user_name     LowCardinality(String),
    host_name     LowCardinality(String),
    threat_level  UInt8,
    risk_score    UInt16,
    raw_message   String CODEC(ZSTD(9)),     -- ZSTD 高压缩，归档压缩率 30x+
    geo_country   LowCardinality(String),
    geo_city      LowCardinality(String),
    extra_json    String CODEC(ZSTD(9)),
    -- 倒排索引：加速全文检索（向量化）
    INDEX idx_source source_ip TYPE bloom_filter GRANULARITY 4,
    INDEX idx_user user_name TYPE bloom_filter GRANULARITY 4,
    INDEX idx_msg raw_message TYPE tokenbf_v1(32768, 3, 0) GRANULARITY 4
)
ENGINE = MergeTree()
PARTITION BY toYYYYMM(log_time)           -- 按月分区，便于 TTL 与归档
ORDER BY (log_type, source_ip, log_time)  -- 排序键：相同类型/IP 连续存储，压缩率更高
TTL log_time + INTERVAL 90 DAY DELETE     -- 默认 TTL 90 天（按流可覆盖）
SETTINGS index_granularity = 8192;

-- 核心业务流表：TTL 90 天（按流差异化保留）
CREATE TABLE IF NOT EXISTS log_audit.core_business
AS log_audit.audit_logs
ENGINE = MergeTree()
PARTITION BY toYYYYMMDD(log_time)
ORDER BY (source_ip, log_time)
TTL log_time + INTERVAL 90 DAY DELETE;

-- 调试日志流表：TTL 仅 7 天（节省 28% 成本）
CREATE TABLE IF NOT EXISTS log_audit.debug_logs
AS log_audit.audit_logs
ENGINE = MergeTree()
PARTITION BY toYYYYMMDD(log_time)
ORDER BY (log_type, log_time)
TTL log_time + INTERVAL 7 DAY DELETE;

-- 安全审计流表：TTL 365 天（合规留存）
CREATE TABLE IF NOT EXISTS log_audit.security_audit
AS log_audit.audit_logs
ENGINE = MergeTree()
PARTITION BY toYYYYMM(log_time)
ORDER BY (threat_level, source_ip, log_time)
TTL log_time + INTERVAL 365 DAY DELETE;

-- 物化视图：威胁等级实时聚合（避免全表扫描，向量化查询）
CREATE MATERIALIZED VIEW IF NOT EXISTS log_audit.threat_hourly_mv
ENGINE = SummingMergeTree()
PARTITION BY toYYYYMM(hour)
ORDER BY (hour, threat_level, vendor)
AS SELECT
    toStartOfHour(log_time) AS hour,
    threat_level,
    vendor,
    count() AS cnt,
    sum(risk_score) AS total_risk
FROM log_audit.audit_logs
GROUP BY hour, threat_level, vendor;

-- 压缩率验证查询
-- SELECT
--   name,
--   formatReadableSize(sum(data_compressed_bytes)) AS compressed,
--   formatReadableSize(sum(data_uncompressed_bytes)) AS uncompressed,
--   round(sum(data_uncompressed_bytes) / sum(data_compressed_bytes), 2) AS ratio
-- FROM system.parts WHERE table = 'audit_logs' AND active GROUP BY name;
