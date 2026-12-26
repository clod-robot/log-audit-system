-- ================================================================
-- 日志审计系统 MySQL 8.0 数据库初始化脚本
-- 数据库: log_audit   字符集: utf8mb4
-- ================================================================
CREATE DATABASE IF NOT EXISTS log_audit DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE log_audit;

-- ---------------- 审计日志表 ----------------
CREATE TABLE IF NOT EXISTS audit_log (
  id            BIGINT       NOT NULL COMMENT '主键',
  event_id      VARCHAR(64)  COMMENT '全局唯一事件ID',
  log_time      DATETIME     COMMENT '日志时间',
  log_type      VARCHAR(32)  COMMENT '日志类型 syslog/snmp_trap/file/agent/database',
  vendor        VARCHAR(64)  COMMENT '厂商品牌',
  product       VARCHAR(64)  COMMENT '产品类型',
  event_name    VARCHAR(128) COMMENT '事件名称',
  event_category VARCHAR(64) COMMENT '事件分类',
  source_ip     VARCHAR(64)  COMMENT '源IP',
  dest_ip       VARCHAR(64)  COMMENT '目的IP',
  source_port   INT          COMMENT '源端口',
  dest_port     INT          COMMENT '目的端口',
  protocol      VARCHAR(16)  COMMENT '协议',
  user_name     VARCHAR(64)  COMMENT '用户名',
  host_name     VARCHAR(128) COMMENT '主机名',
  threat_level  TINYINT      DEFAULT 2 COMMENT '威胁等级1-5',
  risk_score    INT          DEFAULT 0 COMMENT '风险分值0-100',
  raw_message   TEXT         COMMENT '原始日志',
  rule_id       BIGINT       COMMENT '命中规则ID',
  rule_name     VARCHAR(128) COMMENT '命中规则名称',
  geo_country   VARCHAR(64)  COMMENT '国家',
  geo_city      VARCHAR(64)  COMMENT '城市',
  extra_json    TEXT         COMMENT '扩展字段JSON（200+维度规范化结果）',
  parse_status  VARCHAR(16)  COMMENT '解析状态 PARSED/PARTIAL/UNRECOGNIZED',
  parser_name   VARCHAR(32)  COMMENT '命中的解析器 json/cef/leef/syslog/grok-*/dp-template/raw',
  watermark     VARCHAR(64)  COMMENT '不可篡改水印 WM1-xxxx',
  repeat_count  INT          NOT NULL DEFAULT 1 COMMENT '重复聚合计数（同窗口结构相同日志累计条数）',
  last_time     DATETIME     NULL COMMENT '重复日志最近一次出现时间',
  node_code     VARCHAR(64)  COMMENT '归属节点编码（分级分权数据面过滤依据）',
  create_time   DATETIME     DEFAULT CURRENT_TIMESTAMP COMMENT '入库时间',
  deleted       TINYINT      DEFAULT 0 COMMENT '逻辑删除',
  PRIMARY KEY (id),
  -- 幂等去重：event_id 唯一（同一逻辑事件重复投递/重放只保留一条）；deleted 参与索引以兼容逻辑删除
  UNIQUE KEY uk_event_id (event_id, deleted),
  -- 列表主路径：WHERE deleted=0 ORDER BY log_time DESC, id DESC（InnoDB 二级索引隐含主键，可满足 id 兜底排序）
  KEY idx_deleted_log_time (deleted, log_time),
  -- 数据范围收敛 + 时间窗：SELF / NODE 两级分权过滤
  KEY idx_user_time (user_name, log_time),
  KEY idx_node_time (node_code, log_time),
  -- 资产基线聚合 / 主机名过滤
  KEY idx_host_time (host_name, log_time),
  -- 等值过滤与 TOP 来源聚合
  KEY idx_source_ip (source_ip),
  KEY idx_dest_ip (dest_ip),
  -- 留存趋势 / 归档扫描 / 资产发现按入库时间范围检索
  KEY idx_create_time (create_time),
  KEY idx_event_category (event_category),
  -- event_id 等值查询已由 uk_event_id 覆盖（最左前缀），不再重复建普通索引
  KEY idx_parse_status (parse_status),
  KEY idx_threat_level (threat_level)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='审计日志表';

-- ---------------- 安全告警表 ----------------
CREATE TABLE IF NOT EXISTS alert_event (
  id            BIGINT       NOT NULL COMMENT '主键',
  event_id      VARCHAR(64)  COMMENT '事件ID',
  alert_title   VARCHAR(200) COMMENT '告警标题',
  alert_type    VARCHAR(64)  COMMENT '告警类型',
  threat_level  TINYINT      COMMENT '威胁等级1-5',
  rule_id       BIGINT       COMMENT '规则ID',
  rule_name     VARCHAR(128) COMMENT '规则名称',
  source_ip     VARCHAR(64)  COMMENT '源IP',
  dest_ip       VARCHAR(64)  COMMENT '目的IP',
  user_name     VARCHAR(64)  COMMENT '账号',
  asset_name    VARCHAR(128) COMMENT '资产名称',
  risk_score    INT          COMMENT '风险分值',
  geo_country   VARCHAR(64)  COMMENT '国家',
  geo_city      VARCHAR(64)  COMMENT '城市',
  raw_message   TEXT         COMMENT '原始日志摘要',
  status        TINYINT      DEFAULT 0 COMMENT '状态0未处理1处理中2已忽略3已闭环',
  handle_by     VARCHAR(64)  COMMENT '处置人',
  handle_remark VARCHAR(500) COMMENT '处置备注',
  event_time    DATETIME     COMMENT '事件时间',
  create_time   DATETIME     DEFAULT CURRENT_TIMESTAMP,
  deleted       TINYINT      DEFAULT 0,
  PRIMARY KEY (id),
  -- 告警列表主路径（时间倒序分页）
  KEY idx_deleted_event_time (deleted, event_time),
  -- 处置状态 / 危险级别 / 告警类型 + 时间窗的组合过滤
  KEY idx_status_time (deleted, status, event_time),
  KEY idx_level_time (deleted, threat_level, event_time),
  KEY idx_type_time (deleted, alert_type, event_time),
  KEY idx_source_ip (source_ip),
  -- 报表 TOP 规则聚合与规则名检索
  KEY idx_rule_name (rule_name),
  KEY idx_user_name (user_name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='安全告警事件表';

-- ---------------- 安全规则表 ----------------
CREATE TABLE IF NOT EXISTS security_rule (
  id            BIGINT       NOT NULL COMMENT '主键',
  rule_code     VARCHAR(64)  COMMENT '规则编码',
  rule_name     VARCHAR(200) COMMENT '规则名称',
  rule_category VARCHAR(64)  COMMENT '规则分类',
  rule_type     VARCHAR(32)  COMMENT 'simple/threshold/correlation/aggregate',
  threat_level  TINYINT      COMMENT '威胁等级',
  risk_score    INT          COMMENT '风险分值',
  condition_expr VARCHAR(1000) COMMENT '检测条件表达式',
  time_window   INT          COMMENT '时间窗口秒',
  threshold     INT          COMMENT '触发阈值',
  description   VARCHAR(500) COMMENT '规则描述',
  builtin       TINYINT      DEFAULT 0 COMMENT '是否内置',
  enabled       TINYINT      DEFAULT 1 COMMENT '是否启用',
  hit_count     BIGINT       DEFAULT 0 COMMENT '命中次数',
  last_hit_time DATETIME     COMMENT '最后命中时间',
  create_time   DATETIME     DEFAULT CURRENT_TIMESTAMP,
  update_time   DATETIME     DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  deleted       BIGINT NOT NULL      DEFAULT 0,
  PRIMARY KEY (id),
  UNIQUE KEY uk_rule_code (rule_code, deleted),
  KEY idx_category (rule_category),
  KEY idx_enabled_deleted (enabled, deleted),
  KEY idx_deleted_create (deleted, create_time),
  KEY idx_rule_type (rule_type),
  KEY idx_builtin_deleted (builtin, deleted)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='关联分析规则表';

-- ---------------- 资产表 ----------------
CREATE TABLE IF NOT EXISTS asset (
  id          BIGINT       NOT NULL COMMENT '主键',
  asset_name  VARCHAR(200) COMMENT '资产名称',
  asset_ip    VARCHAR(64)  COMMENT '资产IP',
  asset_type  VARCHAR(64)  COMMENT '资产类型',
  vendor      VARCHAR(64)  COMMENT '厂商',
  model       VARCHAR(64)  COMMENT '型号',
  os          VARCHAR(64)  COMMENT '操作系统',
  owner       VARCHAR(64)  COMMENT '责任人',
  importance  TINYINT      COMMENT '重要程度1-5',
  status      TINYINT      DEFAULT 1 COMMENT '状态1在线0离线',
  location    VARCHAR(128) COMMENT '位置',
  tags        VARCHAR(200) COMMENT '标签',
  create_time DATETIME     DEFAULT CURRENT_TIMESTAMP,
  deleted     TINYINT      DEFAULT 0,
  PRIMARY KEY (id),
  KEY idx_asset_ip (asset_ip),
  KEY idx_asset_type (asset_type)
  -- 注：risk_score / lifecycle_status / classified_level 为幂等扩展列，
  -- 其索引在文件末尾统一补齐（列创建早于建索引）
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='资产台账表';

-- ---------------- 系统用户表 ----------------
CREATE TABLE IF NOT EXISTS sys_user (
  id             BIGINT       NOT NULL COMMENT '主键',
  username       VARCHAR(64)  COMMENT '用户名',
  password       VARCHAR(200) COMMENT '密码(BCrypt)',
  real_name      VARCHAR(64)  COMMENT '真实姓名',
  email          VARCHAR(128) COMMENT '邮箱',
  phone          VARCHAR(32)  COMMENT '手机',
  role           VARCHAR(32)  COMMENT '角色 ADMIN/AUDITOR/OPERATOR',
  status         TINYINT      DEFAULT 1 COMMENT '状态1启用0禁用',
  mfa_enabled    TINYINT      DEFAULT 0 COMMENT 'MFA双因素认证开关 1启用0未启用(等保三级身份鉴别)',
  mfa_secret     VARCHAR(128) COMMENT 'TOTP密钥(Base32),后端持有绝不下发前端',
  mfa_recovery_hash JSON      COMMENT '一次性恢复码SHA-256摘要数组,用后即销',
  password_update_time  DATETIME COMMENT '最近一次设置/修改密码时间(用于定期更换判定)',
  password_must_change  TINYINT DEFAULT 0 COMMENT '下次登录必须修改密码 1是0否',
  last_login_time DATETIME    COMMENT '最后登录时间',
  create_time    DATETIME     DEFAULT CURRENT_TIMESTAMP,
  deleted        BIGINT NOT NULL      DEFAULT 0,
  PRIMARY KEY (id),
  UNIQUE KEY uk_username (username, deleted)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='系统用户表';

-- ---------------- 用户历史密码表（防密码复用） ----------------
CREATE TABLE IF NOT EXISTS sys_user_password_history (
  id            BIGINT       NOT NULL COMMENT '主键',
  user_id       BIGINT       NOT NULL COMMENT '用户ID',
  password_hash VARCHAR(200) NOT NULL COMMENT '历史密码哈希(BCrypt)',
  create_time   DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_pwd_hist_user (user_id, create_time)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='用户历史密码哈希表';

-- ---------------- 初始管理员账号 ----------------
-- 安全修复：初始口令已改为 CSPRNG 随机强口令（见 infra/.env 的 INIT_ADMIN_PASSWORD）。
-- 下方哈希对应该随机口令，不再使用弱口令 admin123；首次登录后必须强制修改。
-- 生产环境应通过 Secret 注入初始口令哈希，或首次登录强制改密后再启用账号。
INSERT INTO sys_user (id, username, password, real_name, role, status, password_update_time, password_must_change)
VALUES (1, 'admin', '$2b$10$eBgOe8tbju0bns0DBorzo.TNNHJo7hQ0P1aRRe/AcZdlMDdx/1qBK', '系统管理员', 'ADMIN', 1, NOW(), 1)
ON DUPLICATE KEY UPDATE username = username;

-- ---------------- 事件保留策略说明 ----------------
-- 合规留存要求: >= 6个月(180天)
-- MySQL 结构化元数据可通过定时任务清理(event_time < NOW() - INTERVAL 180 DAY)
-- 原始全文日志在 Elasticsearch 通过 ILM 策略滚动删除(见 docs/部署文档.md)

-- ================================================================
-- 多源异构采集 / 云原生适配 / 自动化采集编排
-- ================================================================

-- ---------------- 采集数据源 ----------------
CREATE TABLE IF NOT EXISTS collect_datasource (
  id                BIGINT       NOT NULL COMMENT '主键',
  source_name       VARCHAR(128) NOT NULL COMMENT '数据源名称',
  protocol          VARCHAR(32)  NOT NULL COMMENT 'SYSLOG_UDP/SYSLOG_TCP/SNMP_TRAP/HTTP/JDBC/WMI/FTP/SFTP/KAFKA/AGENT/CLOUD_LOG',
  asset_category    VARCHAR(32)  COMMENT '网络设备/安全设备/主机/数据库/中间件/业务系统/云产品',
  vendor            VARCHAR(64)  COMMENT '厂商品牌',
  product           VARCHAR(64)  COMMENT '产品/型号系列',
  model             VARCHAR(64)  COMMENT '型号',
  host              VARCHAR(128) COMMENT '主机/域名',
  port              INT          COMMENT '端口',
  config_json       TEXT         COMMENT '协议参数JSON',
  access_token_hash VARCHAR(128) COMMENT '被动接入令牌SHA-256',
  cloud_account_id  BIGINT       COMMENT '关联云账号',
  resource_id       VARCHAR(128) COMMENT '云资源实例ID',
  enabled           TINYINT      DEFAULT 1 COMMENT '1启用0停用',
  health_status     TINYINT      DEFAULT 1 COMMENT '1正常0异常',
  last_error        VARCHAR(500) COMMENT '最近错误',
  last_heartbeat    DATETIME     COMMENT '最近数据到达时间',
  collected_count   BIGINT       DEFAULT 0 COMMENT '累计采集条数',
  error_count       BIGINT       DEFAULT 0 COMMENT '累计错误次数',
  remark            VARCHAR(500) COMMENT '备注',
  create_time       DATETIME     DEFAULT CURRENT_TIMESTAMP,
  update_time       DATETIME     DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  deleted           TINYINT      DEFAULT 0,
  PRIMARY KEY (id),
  KEY idx_protocol (protocol),
  KEY idx_enabled (enabled),
  KEY idx_cloud_resource (cloud_account_id, resource_id),
  -- 采集列表分页（deleted + enabled 过滤）与按协议启用状态统计
  KEY idx_deleted_enabled (deleted, enabled),
  KEY idx_deleted_protocol (deleted, protocol, enabled),
  KEY idx_deleted_create (deleted, create_time)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='采集数据源';

-- ---------------- 自动化采集规则 ----------------
CREATE TABLE IF NOT EXISTS collect_rule (
  id               BIGINT       NOT NULL COMMENT '主键',
  rule_name        VARCHAR(128) NOT NULL COMMENT '规则名称',
  cloud_account_id BIGINT       COMMENT '云账号ID',
  provider         VARCHAR(32)  COMMENT 'ALIYUN/TENCENT/HUAWEI',
  product_code     VARCHAR(32)  COMMENT '云产品编码',
  scope_type       VARCHAR(16)  DEFAULT 'ALL' COMMENT 'ALL/INSTANCE_FILTER/ATTRIBUTE_FILTER',
  instance_ids     TEXT         COMMENT '实例过滤：逗号分隔实例ID',
  attribute_filter TEXT         COMMENT '属性过滤：JSON条件',
  region_scope     VARCHAR(512) COMMENT '区域范围 ALL 或逗号分隔',
  auto_create      TINYINT      DEFAULT 1 COMMENT '发现后自动建源',
  protocol         VARCHAR(32)  DEFAULT 'CLOUD_LOG' COMMENT '建源协议',
  interval_sec     INT          DEFAULT 300 COMMENT '发现间隔秒',
  enabled          TINYINT      DEFAULT 1,
  last_run_time    DATETIME     COMMENT '最近执行时间',
  discovered_count INT          DEFAULT 0 COMMENT '最近发现实例数',
  last_result      VARCHAR(500) COMMENT '最近执行结果',
  create_time      DATETIME     DEFAULT CURRENT_TIMESTAMP,
  update_time      DATETIME     DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  deleted          TINYINT      DEFAULT 0,
  PRIMARY KEY (id),
  KEY idx_account (cloud_account_id),
  KEY idx_enabled (enabled),
  KEY idx_deleted_enabled (deleted, enabled),
  KEY idx_deleted_create (deleted, create_time)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='自动化采集编排规则';

-- ---------------- 云账号 ----------------
CREATE TABLE IF NOT EXISTS cloud_account (
  id                BIGINT       NOT NULL COMMENT '主键',
  account_name      VARCHAR(128) NOT NULL COMMENT '账号名称',
  provider          VARCHAR(32)  NOT NULL COMMENT 'ALIYUN/TENCENT/HUAWEI',
  account_id        VARCHAR(128) COMMENT '云主账号ID',
  access_key_id     VARCHAR(128) COMMENT 'AK ID',
  access_key_secret VARCHAR(512) COMMENT 'AK Secret(AES-GCM加密)',
  role_arn          VARCHAR(255) COMMENT '跨账号角色ARN',
  sts_duration      INT          DEFAULT 3600 COMMENT 'STS时长秒',
  region_scope      VARCHAR(512) COMMENT '区域范围 ALL 或逗号分隔',
  endpoint          VARCHAR(255) COMMENT '自定义Endpoint',
  enabled           TINYINT      DEFAULT 1,
  status            TINYINT      DEFAULT 1 COMMENT '1正常0异常',
  last_error        VARCHAR(500),
  last_sync_time    DATETIME,
  create_time       DATETIME     DEFAULT CURRENT_TIMESTAMP,
  update_time       DATETIME     DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  deleted           TINYINT      DEFAULT 0,
  PRIMARY KEY (id),
  KEY idx_provider (provider),
  KEY idx_enabled (enabled),
  KEY idx_deleted_provider (deleted, provider, enabled),
  KEY idx_deleted_create (deleted, create_time)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='云账号（跨账号跨区域）';

-- ---------------- 云资源实例（自动发现） ----------------
CREATE TABLE IF NOT EXISTS cloud_resource (
  id                BIGINT       NOT NULL COMMENT '主键',
  cloud_account_id  BIGINT       NOT NULL COMMENT '云账号ID',
  provider          VARCHAR(32)  COMMENT '云厂商',
  region            VARCHAR(64)  COMMENT '区域',
  resource_category VARCHAR(32)  COMMENT 'storage/network/database/security/compute/middleware',
  product_code      VARCHAR(32)  COMMENT '云产品编码',
  instance_id       VARCHAR(128) COMMENT '实例ID',
  instance_name     VARCHAR(200) COMMENT '实例名称',
  attributes_json   TEXT         COMMENT '实例属性JSON',
  collect_status    TINYINT      DEFAULT 0 COMMENT '0未采集1采集中2已排除',
  datasource_id     BIGINT       COMMENT '关联数据源ID',
  last_seen         DATETIME     COMMENT '最近发现时间',
  create_time       DATETIME     DEFAULT CURRENT_TIMESTAMP,
  update_time       DATETIME     DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  deleted           BIGINT NOT NULL      DEFAULT 0,
  PRIMARY KEY (id),
  UNIQUE KEY uk_account_region_instance (cloud_account_id, region, instance_id, deleted),
  KEY idx_product (product_code),
  KEY idx_status (collect_status),
  -- 按账号同步资源（资产发现主路径）/ 资源列表按最近发现时间倒序
  KEY idx_deleted_account (deleted, cloud_account_id, collect_status),
  KEY idx_deleted_last_seen (deleted, last_seen)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='云资源实例';

-- ---------------- Agent 代理节点 ----------------
CREATE TABLE IF NOT EXISTS collect_agent (
  id             BIGINT       NOT NULL COMMENT '主键',
  agent_id       VARCHAR(64)  NOT NULL COMMENT 'Agent唯一标识',
  agent_name     VARCHAR(128) COMMENT 'Agent名称',
  host_ip        VARCHAR(64)  COMMENT '主机IP',
  host_name      VARCHAR(128) COMMENT '主机名',
  os             VARCHAR(64)  COMMENT '操作系统',
  version        VARCHAR(32)  COMMENT 'Agent版本',
  token_hash     VARCHAR(128) COMMENT '上报令牌SHA-256',
  status         TINYINT      DEFAULT 1 COMMENT '1在线0离线',
  last_heartbeat DATETIME,
  log_count      BIGINT       DEFAULT 0 COMMENT '累计上报条数',
  config_json    TEXT         COMMENT '下发配置JSON',
  create_time    DATETIME     DEFAULT CURRENT_TIMESTAMP,
  update_time    DATETIME     DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  deleted        BIGINT NOT NULL      DEFAULT 0,
  PRIMARY KEY (id),
  UNIQUE KEY uk_agent_id (agent_id, deleted),
  KEY idx_status (status),
  KEY idx_deleted_status (deleted, status),
  KEY idx_deleted_heartbeat (deleted, last_heartbeat)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='Agent代理节点';

-- ---------------- 日志归档清单（哈希链，保障不可篡改） ----------------
CREATE TABLE IF NOT EXISTS log_archive_manifest (
  id               BIGINT       NOT NULL COMMENT '主键',
  archive_id       VARCHAR(64)  NOT NULL COMMENT '归档唯一ID',
  partition_date   DATE         COMMENT '按天分区日期',
  file_name        VARCHAR(255) COMMENT '归档文件名',
  file_path        VARCHAR(512) COMMENT '归档文件绝对路径',
  record_count     BIGINT       DEFAULT 0 COMMENT '归档条数',
  raw_bytes        BIGINT       DEFAULT 0 COMMENT '归档前原始字节数',
  compressed_bytes BIGINT       DEFAULT 0 COMMENT '压缩后字节数',
  checksum         VARCHAR(128) COMMENT '归档文件SHA-256',
  prev_hash        VARCHAR(128) COMMENT '前一条链哈希',
  chain_hash       VARCHAR(128) COMMENT '当前链哈希 SHA256(prev|checksum|archiveId)',
  compression      VARCHAR(16)  DEFAULT 'GZIP' COMMENT '压缩算法',
  storage_volume   VARCHAR(512) COMMENT '存储卷路径',
  status           VARCHAR(16)  DEFAULT 'SEALED' COMMENT 'SEALED/VERIFIED/CORRUPTED/PURGED',
  backup_status    VARCHAR(16)  DEFAULT 'NONE' COMMENT 'NONE/DONE/FAILED',
  backup_target    VARCHAR(512) COMMENT '备份目标描述',
  backup_time      DATETIME     COMMENT '备份时间',
  create_time      DATETIME     DEFAULT CURRENT_TIMESTAMP COMMENT '创建时间',
  PRIMARY KEY (id),
  UNIQUE KEY uk_archive_id (archive_id),
  KEY idx_partition_date (partition_date),
  KEY idx_status (status),
  KEY idx_backup_status (backup_status),
  -- 分片列表倒序分页 / 过期清理 / 备份补偿扫描 / 最近一次备份时间
  KEY idx_partition_id (partition_date, id),
  KEY idx_status_backup (status, backup_status),
  KEY idx_expire (partition_date, status),
  KEY idx_backup_done_time (backup_status, backup_time)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='日志归档清单（哈希链，不可篡改）';

-- ---------------- 系统配置（Web 管理端可视化设置中心） ----------------
CREATE TABLE IF NOT EXISTS sys_config (
  id           BIGINT       NOT NULL COMMENT '主键',
  config_key   VARCHAR(64)  NOT NULL COMMENT '配置键（全局唯一）',
  config_value VARCHAR(512) COMMENT '配置值（字符串存储）',
  category     VARCHAR(32)  NOT NULL DEFAULT 'general' COMMENT '分组 general/network/ntp',
  description  VARCHAR(255) COMMENT '说明',
  update_time  DATETIME     DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP COMMENT '更新时间',
  update_by    VARCHAR(64)  COMMENT '修改人',
  PRIMARY KEY (id),
  UNIQUE KEY uk_config_key (config_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='系统配置（Web 管理端设置中心）';

-- ---------------- 存量库幂等升级：audit_log 范式化字段 ----------------
DROP PROCEDURE IF EXISTS upgrade_audit_log_normalization;
DELIMITER $$
CREATE PROCEDURE upgrade_audit_log_normalization()
BEGIN
  IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS
                 WHERE TABLE_SCHEMA='log_audit' AND TABLE_NAME='audit_log' AND COLUMN_NAME='parse_status') THEN
    ALTER TABLE audit_log ADD COLUMN parse_status VARCHAR(16) COMMENT '解析状态 PARSED/PARTIAL/UNRECOGNIZED' AFTER extra_json;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS
                 WHERE TABLE_SCHEMA='log_audit' AND TABLE_NAME='audit_log' AND COLUMN_NAME='parser_name') THEN
    ALTER TABLE audit_log ADD COLUMN parser_name VARCHAR(32) COMMENT '命中的解析器' AFTER parse_status;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS
                 WHERE TABLE_SCHEMA='log_audit' AND TABLE_NAME='audit_log' AND COLUMN_NAME='watermark') THEN
    ALTER TABLE audit_log ADD COLUMN watermark VARCHAR(64) COMMENT '不可篡改水印 WM1-xxxx' AFTER parser_name;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM information_schema.STATISTICS
                 WHERE TABLE_SCHEMA='log_audit' AND TABLE_NAME='audit_log' AND INDEX_NAME='idx_parse_status') THEN
    ALTER TABLE audit_log ADD INDEX idx_parse_status (parse_status);
  END IF;
  IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS
                 WHERE TABLE_SCHEMA='log_audit' AND TABLE_NAME='audit_log' AND COLUMN_NAME='node_code') THEN
    ALTER TABLE audit_log ADD COLUMN node_code VARCHAR(64) COMMENT '归属节点编码（分级分权数据面过滤依据）' AFTER watermark;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM information_schema.STATISTICS
                 WHERE TABLE_SCHEMA='log_audit' AND TABLE_NAME='audit_log' AND INDEX_NAME='idx_node_code') THEN
    ALTER TABLE audit_log ADD INDEX idx_node_code (node_code);
  END IF;
  -- 重复日志聚合：计数与最近出现时间
  IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS
                 WHERE TABLE_SCHEMA='log_audit' AND TABLE_NAME='audit_log' AND COLUMN_NAME='repeat_count') THEN
    ALTER TABLE audit_log ADD COLUMN repeat_count INT NOT NULL DEFAULT 1 COMMENT '重复聚合计数（同窗口结构相同日志累计条数）' AFTER watermark;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS
                 WHERE TABLE_SCHEMA='log_audit' AND TABLE_NAME='audit_log' AND COLUMN_NAME='last_time') THEN
    ALTER TABLE audit_log ADD COLUMN last_time DATETIME NULL COMMENT '重复日志最近一次出现时间' AFTER repeat_count;
  END IF;
END$$
DELIMITER ;
CALL upgrade_audit_log_normalization();
DROP PROCEDURE IF EXISTS upgrade_audit_log_normalization;

-- ============ 深度分析三件套：关联分析 / 安全场景 / 行为基线 ============

-- ---------------- 关联分析事件链表 ----------------
CREATE TABLE IF NOT EXISTS event_chain (
  id              BIGINT       NOT NULL COMMENT '主键',
  chain_key       VARCHAR(64)  COMMENT '链路唯一键(维度+主体+时间桶)',
  chain_title     VARCHAR(200) COMMENT '链路标题',
  dimension       VARCHAR(32)  COMMENT '关联维度 SOURCE_IP/USER_NAME/DEST_IP',
  dim_key         VARCHAR(64)  COMMENT '维度主体值',
  device_count    INT          DEFAULT 0 COMMENT '涉及设备数',
  event_count     INT          DEFAULT 0 COMMENT '事件总数',
  alert_count     INT          DEFAULT 0 COMMENT '关联告警数',
  max_threat_level TINYINT     COMMENT '链路内最高威胁等级1-5',
  risk_score      INT          COMMENT '链路综合风险分',
  start_time      DATETIME     COMMENT '链路起始时间',
  end_time        DATETIME     COMMENT '链路结束时间',
  chain_json      MEDIUMTEXT   COMMENT '链路明细JSON(时间轴事件节点)',
  status          TINYINT      DEFAULT 0 COMMENT '状态0开放1已归档',
  create_time     DATETIME     DEFAULT CURRENT_TIMESTAMP,
  deleted         TINYINT      DEFAULT 0,
  PRIMARY KEY (id),
  UNIQUE KEY uk_chain_key (chain_key),
  KEY idx_dimension (dimension),
  -- 攻击链列表按风险倒序分页（风险 + 结束时间同一索引完成过滤与排序）
  KEY idx_deleted_risk_end (deleted, risk_score, end_time),
  KEY idx_deleted_create (deleted, create_time)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='多维度关联分析事件链表';

-- ---------------- 预置安全场景表 ----------------
CREATE TABLE IF NOT EXISTS security_scenario (
  id             BIGINT       NOT NULL COMMENT '主键',
  scenario_code  VARCHAR(64)  COMMENT '场景编码 SC-XXXX-XX',
  scenario_name  VARCHAR(200) COMMENT '场景名称',
  category       VARCHAR(32)  COMMENT '大类：非法访问/可疑入侵/病毒爆发/设备异常/弱点攻击',
  description    VARCHAR(500) COMMENT '场景说明',
  attack_chain   VARCHAR(500) COMMENT '典型攻击链路',
  rule_codes     TEXT         COMMENT '映射规则编码逗号分隔',
  enabled        TINYINT      DEFAULT 1 COMMENT '是否启用',
  builtin        TINYINT      DEFAULT 0 COMMENT '是否内置',
  create_time    DATETIME     DEFAULT CURRENT_TIMESTAMP,
  update_time    DATETIME     DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  deleted        BIGINT NOT NULL      DEFAULT 0,
  PRIMARY KEY (id),
  UNIQUE KEY uk_scenario_code (scenario_code, deleted),
  KEY idx_category (category)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='预置安全场景表';

-- ---------------- 行为基线表 ----------------
CREATE TABLE IF NOT EXISTS behavior_baseline (
  id             BIGINT       NOT NULL COMMENT '主键',
  subject_type   VARCHAR(16)  COMMENT '主体类型 USER/ASSET',
  subject_key    VARCHAR(128) COMMENT '主体标识',
  dimension      VARCHAR(32)  COMMENT '维度 LOGIN_HOUR/LOGIN_IP/OP_FREQ/TRAFFIC',
  baseline_json  MEDIUMTEXT   COMMENT '基线数据JSON',
  sample_count   BIGINT       COMMENT '样本数量',
  mean_value     DOUBLE       COMMENT '日均值',
  std_value      DOUBLE       COMMENT '日标准差',
  last_train_time DATETIME    COMMENT '最后训练时间',
  create_time    DATETIME     DEFAULT CURRENT_TIMESTAMP,
  update_time    DATETIME     DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  UNIQUE KEY uk_subject_dim (subject_type, subject_key, dimension),
  KEY idx_dimension (dimension),
  -- 取最近训练基线：避免全表 filesort
  KEY idx_last_train (last_train_time)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='行为基线表';

-- ---------------- 异常行为事件表 ----------------
CREATE TABLE IF NOT EXISTS behavior_anomaly (
  id              BIGINT       NOT NULL COMMENT '主键',
  subject_type    VARCHAR(16)  COMMENT '主体类型 USER/ASSET',
  subject_key     VARCHAR(128) COMMENT '主体标识',
  dimension       VARCHAR(32)  COMMENT '偏离维度',
  anomaly_type    VARCHAR(64)  COMMENT '异常类型',
  deviation_score INT          COMMENT '偏离分数0-100',
  actual_value    VARCHAR(200) COMMENT '实际观测值',
  expected_value  VARCHAR(200) COMMENT '基线期望值',
  detail_json     TEXT         COMMENT '异常明细JSON',
  status          TINYINT      DEFAULT 0 COMMENT '状态0未处理1已确认2误报忽略',
  event_time      DATETIME     COMMENT '事件时间',
  create_time     DATETIME     DEFAULT CURRENT_TIMESTAMP,
  deleted         TINYINT      DEFAULT 0,
  PRIMARY KEY (id),
  -- 异常列表按偏离度倒序 + 状态/维度统计
  KEY idx_deleted_score_time (deleted, deviation_score, event_time),
  KEY idx_deleted_status_dim (deleted, status, dimension),
  KEY idx_subject (subject_type, subject_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='异常行为事件表';

-- ============ 通知 / 溯源 / 响应联动三模块 ============

CREATE TABLE IF NOT EXISTS notification_channel (
  id            BIGINT       NOT NULL COMMENT '主键',
  channel_name  VARCHAR(128) COMMENT '渠道名称',
  channel_type  VARCHAR(32)  COMMENT 'MESSAGE/EMAIL/SMS/WEBHOOK',
  config_json   TEXT         COMMENT '渠道配置JSON（SMTP/网关/Webhook）',
  remark        VARCHAR(500) COMMENT '备注',
  enabled       TINYINT      DEFAULT 1,
  create_time   DATETIME     DEFAULT CURRENT_TIMESTAMP,
  update_time   DATETIME     DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  deleted       TINYINT      DEFAULT 0,
  PRIMARY KEY (id),
  KEY idx_type (channel_type)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='告警通知渠道表';

CREATE TABLE IF NOT EXISTS alert_policy (
  id             BIGINT       NOT NULL COMMENT '主键',
  policy_name    VARCHAR(128) COMMENT '策略名称',
  min_level      TINYINT      COMMENT '最低威胁等级1-5',
  alert_type     VARCHAR(200) COMMENT '事件类型，空=全部',
  channel_types  VARCHAR(200) COMMENT '渠道类型列表，空=全部',
  recipients     VARCHAR(1000) COMMENT '接收人（邮箱/手机号）',
  enabled        TINYINT      DEFAULT 1,
  remark         VARCHAR(500) COMMENT '备注',
  create_time    DATETIME     DEFAULT CURRENT_TIMESTAMP,
  update_time    DATETIME     DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  deleted        TINYINT      DEFAULT 0,
  PRIMARY KEY (id),
  KEY idx_enabled (enabled)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='告警通知策略表';

CREATE TABLE IF NOT EXISTS notification_message (
  id            BIGINT       NOT NULL COMMENT '主键',
  title         VARCHAR(200) COMMENT '消息标题',
  content       TEXT         COMMENT '消息正文',
  level         TINYINT      COMMENT '威胁等级',
  alert_type    VARCHAR(64)  COMMENT '事件类型',
  source_ip     VARCHAR(64)  COMMENT '源IP',
  user_name     VARCHAR(64)  COMMENT '账号',
  alert_id      BIGINT       COMMENT '关联告警ID',
  channel_type  VARCHAR(32)  COMMENT '渠道类型/失败降级来源',
  recipient     VARCHAR(200) COMMENT '接收人',
  status        TINYINT      DEFAULT 0 COMMENT '0未读1已读',
  create_time   DATETIME     DEFAULT CURRENT_TIMESTAMP,
  deleted       TINYINT      DEFAULT 0,
  PRIMARY KEY (id),
  -- 消息分页：状态过滤 + 时间倒序；未读数统计走覆盖索引
  KEY idx_deleted_status_create (deleted, status, create_time),
  KEY idx_deleted_create (deleted, create_time)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='站内消息中心表';

CREATE TABLE IF NOT EXISTS forensic_query (
  id            BIGINT       NOT NULL COMMENT '主键',
  query_name    VARCHAR(100) COMMENT '检索名称',
  query_json    MEDIUMTEXT   COMMENT '检索条件JSON',
  result_count  BIGINT       COMMENT '命中条数',
  elapsed_ms    BIGINT       COMMENT '检索耗时毫秒',
  created_by    VARCHAR(64)  COMMENT '创建人',
  create_time   DATETIME     DEFAULT CURRENT_TIMESTAMP,
  deleted       TINYINT      DEFAULT 0,
  PRIMARY KEY (id),
  -- 溯源检索历史：软删 + 时间倒序分页
  KEY idx_deleted_create (deleted, create_time)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='溯源检索历史表';

CREATE TABLE IF NOT EXISTS response_action (
  id             BIGINT       NOT NULL COMMENT '主键',
  action_name    VARCHAR(128) COMMENT '动作名称',
  target_type    VARCHAR(32)  COMMENT 'FIREWALL/EDR/WEBHOOK/OTHER',
  url            VARCHAR(500) COMMENT '目标API地址',
  method         VARCHAR(16)  COMMENT 'POST/PUT',
  headers_json   TEXT         COMMENT '自定义请求头JSON',
  body_template  MEDIUMTEXT   COMMENT '请求体模板（支持变量）',
  auth_token     VARCHAR(500) COMMENT 'Bearer令牌/API Key',
  timeout_ms     INT          COMMENT '超时毫秒',
  enabled        TINYINT      DEFAULT 1,
  remark         VARCHAR(500) COMMENT '备注',
  create_time    DATETIME     DEFAULT CURRENT_TIMESTAMP,
  update_time    DATETIME     DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  deleted        TINYINT      DEFAULT 0,
  PRIMARY KEY (id),
  KEY idx_target (target_type)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='响应联动动作表';

CREATE TABLE IF NOT EXISTS response_rule (
  id             BIGINT       NOT NULL COMMENT '主键',
  rule_name      VARCHAR(128) COMMENT '策略名称',
  min_level      TINYINT      COMMENT '最低威胁等级1-5',
  alert_type     VARCHAR(200) COMMENT '事件类型，空=全部',
  action_ids     VARCHAR(500) COMMENT '动作ID列表（逗号分隔）',
  auto_execute   TINYINT      DEFAULT 1 COMMENT '是否自动执行',
  delay_seconds  INT          DEFAULT 0 COMMENT '执行延迟秒',
  enabled        TINYINT      DEFAULT 1,
  remark         VARCHAR(500) COMMENT '备注',
  create_time    DATETIME     DEFAULT CURRENT_TIMESTAMP,
  update_time    DATETIME     DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  deleted        TINYINT      DEFAULT 0,
  PRIMARY KEY (id),
  KEY idx_enabled (enabled)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='响应联动策略表';

CREATE TABLE IF NOT EXISTS response_execution (
  id             BIGINT       NOT NULL COMMENT '主键',
  alert_id       BIGINT       COMMENT '告警ID',
  action_id      BIGINT       COMMENT '动作ID',
  action_name    VARCHAR(128) COMMENT '动作名称',
  trigger_type   VARCHAR(16)  COMMENT 'AUTO/MANUAL/TEST',
  request_body   MEDIUMTEXT   COMMENT '请求体',
  response_body  MEDIUMTEXT   COMMENT '响应摘要',
  status         TINYINT      COMMENT '0失败1成功',
  http_code      INT          COMMENT 'HTTP状态码',
  duration_ms    INT          COMMENT '耗时毫秒',
  error_msg      VARCHAR(500) COMMENT '错误信息',
  create_time    DATETIME     DEFAULT CURRENT_TIMESTAMP,
  deleted        TINYINT      DEFAULT 0,
  PRIMARY KEY (id),
  KEY idx_status (status),
  KEY idx_alert (alert_id),
  KEY idx_create (create_time)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='响应联动执行记录表';

-- ============ 合规基线 / 报表中心 / 自定义报表 ============

CREATE TABLE IF NOT EXISTS compliance_standard (
  id             BIGINT       NOT NULL COMMENT '主键',
  standard_code  VARCHAR(32)  COMMENT '标准编码 DJCP20/CYBERLAW/SOX/ISO27001',
  standard_name  VARCHAR(300) COMMENT '标准全称',
  short_name     VARCHAR(64)  COMMENT '简称',
  version        VARCHAR(64)  COMMENT '版本',
  description    VARCHAR(500) COMMENT '说明',
  enabled        TINYINT      DEFAULT 1,
  builtin        TINYINT      DEFAULT 0,
  create_time    DATETIME     DEFAULT CURRENT_TIMESTAMP,
  update_time    DATETIME     DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  deleted        BIGINT NOT NULL      DEFAULT 0,
  PRIMARY KEY (id),
  UNIQUE KEY uk_standard_code (standard_code, deleted)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='合规标准表';

CREATE TABLE IF NOT EXISTS compliance_check (
  id             BIGINT       NOT NULL COMMENT '主键',
  check_code     VARCHAR(64)  COMMENT '检查项编码 DJCP20-D01-001',
  standard_code  VARCHAR(32)  COMMENT '标准编码',
  domain         VARCHAR(128) COMMENT '控制域',
  control_item   VARCHAR(200) COMMENT '控制项',
  requirement    VARCHAR(500) COMMENT '标准要求',
  check_type     VARCHAR(16)  COMMENT 'AUTO自动判定/MANUAL人工核查',
  check_expr     VARCHAR(64)  COMMENT '自动判定表达式',
  expected       VARCHAR(200) COMMENT '期望值',
  weight         TINYINT      COMMENT '权重1-3',
  level          VARCHAR(8)   COMMENT '重要程度',
  enabled        TINYINT      DEFAULT 1,
  builtin        TINYINT      DEFAULT 0,
  create_time    DATETIME     DEFAULT CURRENT_TIMESTAMP,
  update_time    DATETIME     DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  deleted        BIGINT NOT NULL      DEFAULT 0,
  PRIMARY KEY (id),
  UNIQUE KEY uk_check_code (check_code, deleted),
  KEY idx_std_domain (standard_code, domain)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='合规检查项表';

CREATE TABLE IF NOT EXISTS compliance_assessment (
  id               BIGINT       NOT NULL COMMENT '主键',
  standard_code    VARCHAR(32)  COMMENT '标准编码',
  score            INT          COMMENT '自动核验加权得分',
  total_checks     INT          COMMENT '检查项总数',
  auto_checks      INT          COMMENT '自动判定项数',
  compliant_count  INT          COMMENT '符合数',
  non_compliant_count INT       COMMENT '不符合数',
  pending_count    INT          COMMENT '待核查数',
  result_json      MEDIUMTEXT   COMMENT '逐项评估明细JSON',
  created_by       VARCHAR(64)  COMMENT '评估触发人',
  create_time      DATETIME     DEFAULT CURRENT_TIMESTAMP,
  deleted          TINYINT      DEFAULT 0,
  PRIMARY KEY (id),
  -- 按标准取最新一次评估（MAX(id) 松散索引扫描）
  KEY idx_std_id (standard_code, id),
  KEY idx_std_time (standard_code, create_time)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='合规评估快照表';

CREATE TABLE IF NOT EXISTS report_template (
  id             BIGINT       NOT NULL COMMENT '主键',
  template_code  VARCHAR(128) COMMENT 'RPT-标准-类型-周期-范围',
  template_name  VARCHAR(200) COMMENT '模板名称',
  standard_code  VARCHAR(32)  COMMENT '标准编码',
  report_type    VARCHAR(64)  COMMENT '报表类型',
  period         VARCHAR(16)  COMMENT 'DAY/WEEK/MONTH',
  scope          VARCHAR(16)  COMMENT 'ALL/ZONE/SYSTEM/ASSET/VENDOR',
  description    VARCHAR(500) COMMENT '模板说明',
  enabled        TINYINT      DEFAULT 1,
  builtin        TINYINT      DEFAULT 0,
  create_time    DATETIME     DEFAULT CURRENT_TIMESTAMP,
  update_time    DATETIME     DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  deleted        BIGINT NOT NULL      DEFAULT 0,
  PRIMARY KEY (id),
  UNIQUE KEY uk_template_code (template_code, deleted),
  KEY idx_filter (standard_code, report_type, period, scope),
  KEY idx_deleted_enabled (deleted, enabled, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='报表模板库（1080个）';

CREATE TABLE IF NOT EXISTS report_record (
  id             BIGINT       NOT NULL COMMENT '主键',
  template_code  VARCHAR(128) COMMENT '模板编码',
  template_name  VARCHAR(200) COMMENT '模板名称',
  period         VARCHAR(16)  COMMENT '周期',
  range_start    DATETIME     COMMENT '统计起始',
  range_end      DATETIME     COMMENT '统计截止',
  format         VARCHAR(16)  COMMENT 'DATA/PDF/WORD/CSV',
  row_count      BIGINT       COMMENT '数据行数',
  score          INT          COMMENT '合规得分',
  created_by     VARCHAR(64)  COMMENT '生成人',
  create_time    DATETIME     DEFAULT CURRENT_TIMESTAMP,
  deleted        TINYINT      DEFAULT 0,
  PRIMARY KEY (id),
  -- 报表记录分页：软删 + 时间倒序
  KEY idx_deleted_create (deleted, create_time)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='报表生成与导出记录表';

CREATE TABLE IF NOT EXISTS custom_report (
  id               BIGINT       NOT NULL COMMENT '主键',
  report_name      VARCHAR(128) COMMENT '报表名称',
  datasource       VARCHAR(32)  COMMENT 'audit_log/alert_event',
  dimensions_json  TEXT         COMMENT '分组维度JSON数组',
  metrics_json     TEXT         COMMENT '指标JSON数组',
  filters_json     TEXT         COMMENT '过滤条件JSON',
  chart_type       VARCHAR(16)  COMMENT 'bar/line/pie/table',
  description      VARCHAR(500) COMMENT '说明',
  enabled          TINYINT      DEFAULT 1,
  created_by       VARCHAR(64)  COMMENT '创建人',
  create_time      DATETIME     DEFAULT CURRENT_TIMESTAMP,
  update_time      DATETIME     DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  deleted          TINYINT      DEFAULT 0,
  PRIMARY KEY (id),
  KEY idx_enabled (enabled),
  KEY idx_deleted_enabled (deleted, enabled)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='自定义报表定义表';

-- ============ 态势感知 / 资产统一管理 / 分级分权 / 分布式节点 ============

-- ---------------- 存量表幂等扩展（资产纳管字段） ----------------
SET @c = (SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='asset' AND COLUMN_NAME='classified_level');
SET @s = IF(@c=0, 'ALTER TABLE asset ADD COLUMN classified_level TINYINT COMMENT ''等保定级1-5'' AFTER status', 'SELECT 1');
PREPARE st FROM @s; EXECUTE st; DEALLOCATE PREPARE st;
SET @c = (SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='asset' AND COLUMN_NAME='lifecycle_status');
SET @s = IF(@c=0, 'ALTER TABLE asset ADD COLUMN lifecycle_status VARCHAR(32) COMMENT ''生命周期'' AFTER classified_level', 'SELECT 1');
PREPARE st FROM @s; EXECUTE st; DEALLOCATE PREPARE st;
SET @c = (SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='asset' AND COLUMN_NAME='health_status');
SET @s = IF(@c=0, 'ALTER TABLE asset ADD COLUMN health_status VARCHAR(16) COMMENT ''健康状态'' AFTER lifecycle_status', 'SELECT 1');
PREPARE st FROM @s; EXECUTE st; DEALLOCATE PREPARE st;
SET @c = (SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='asset' AND COLUMN_NAME='risk_score');
SET @s = IF(@c=0, 'ALTER TABLE asset ADD COLUMN risk_score INT COMMENT ''风险分0-100'' AFTER health_status', 'SELECT 1');
PREPARE st FROM @s; EXECUTE st; DEALLOCATE PREPARE st;
SET @c = (SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='asset' AND COLUMN_NAME='alert_count');
SET @s = IF(@c=0, 'ALTER TABLE asset ADD COLUMN alert_count INT DEFAULT 0 COMMENT ''关联告警数'' AFTER risk_score', 'SELECT 1');
PREPARE st FROM @s; EXECUTE st; DEALLOCATE PREPARE st;
SET @c = (SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='asset' AND COLUMN_NAME='discover_source');
SET @s = IF(@c=0, 'ALTER TABLE asset ADD COLUMN discover_source VARCHAR(16) COMMENT ''纳管来源'' AFTER alert_count', 'SELECT 1');
PREPARE st FROM @s; EXECUTE st; DEALLOCATE PREPARE st;
SET @c = (SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='asset' AND COLUMN_NAME='last_seen_time');
SET @s = IF(@c=0, 'ALTER TABLE asset ADD COLUMN last_seen_time DATETIME COMMENT ''最后存活时间'' AFTER discover_source', 'SELECT 1');
PREPARE st FROM @s; EXECUTE st; DEALLOCATE PREPARE st;
SET @c = (SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='asset' AND COLUMN_NAME='update_time');
SET @s = IF(@c=0, 'ALTER TABLE asset ADD COLUMN update_time DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP AFTER create_time', 'SELECT 1');
PREPARE st FROM @s; EXECUTE st; DEALLOCATE PREPARE st;

-- ---------------- 存量表幂等扩展（用户分级分权字段） ----------------
SET @c = (SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='sys_user' AND COLUMN_NAME='node_code');
SET @s = IF(@c=0, 'ALTER TABLE sys_user ADD COLUMN node_code VARCHAR(64) COMMENT ''所属节点'' AFTER role', 'SELECT 1');
PREPARE st FROM @s; EXECUTE st; DEALLOCATE PREPARE st;
SET @c = (SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='sys_user' AND COLUMN_NAME='data_scope_override');
SET @s = IF(@c=0, 'ALTER TABLE sys_user ADD COLUMN data_scope_override VARCHAR(32) COMMENT ''数据范围覆盖'' AFTER node_code', 'SELECT 1');
PREPARE st FROM @s; EXECUTE st; DEALLOCATE PREPARE st;

-- ---------------- 资产生命周期留痕 ----------------
CREATE TABLE IF NOT EXISTS asset_lifecycle_log (
  id          BIGINT       NOT NULL COMMENT '主键',
  asset_id    BIGINT       COMMENT '资产ID',
  asset_name  VARCHAR(200) COMMENT '资产名称',
  action      VARCHAR(32)  COMMENT 'DISCOVER/PROBE/CHANGE/RETIRE',
  from_status VARCHAR(32)  COMMENT '变更前状态',
  to_status   VARCHAR(32)  COMMENT '变更后状态',
  operator    VARCHAR(64)  COMMENT '操作人',
  detail      VARCHAR(500) COMMENT '详情',
  create_time DATETIME     DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  -- 资产时间线 / 按动作取最近记录：避免回表排序
  KEY idx_asset_create_time (asset_id, create_time),
  KEY idx_action_create_time (action, create_time)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='资产生命周期留痕表';

-- ---------------- RBAC 角色 / 用户角色 ----------------
CREATE TABLE IF NOT EXISTS sys_role (
  id           BIGINT       NOT NULL COMMENT '主键',
  role_code    VARCHAR(64)  NOT NULL COMMENT '角色编码',
  role_name    VARCHAR(128) COMMENT '角色名称',
  description  VARCHAR(500) COMMENT '说明',
  permissions  VARCHAR(2000) COMMENT '权限点编码逗号分隔，*=全部',
  data_scope   VARCHAR(32)  COMMENT 'ALL/NODE/SELF',
  builtin      TINYINT      DEFAULT 0 COMMENT '内置角色不可删',
  enabled      TINYINT      DEFAULT 1,
  create_time  DATETIME     DEFAULT CURRENT_TIMESTAMP,
  update_time  DATETIME     DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  deleted      BIGINT NOT NULL      DEFAULT 0,
  PRIMARY KEY (id),
  UNIQUE KEY uk_role_code (role_code, deleted)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='角色与数据权限表';

CREATE TABLE IF NOT EXISTS sys_user_role (
  id        BIGINT       NOT NULL COMMENT '主键(雪花ID)',
  user_id   BIGINT       NOT NULL COMMENT '用户ID',
  role_code VARCHAR(64)  NOT NULL COMMENT '角色编码',
  PRIMARY KEY (id),
  UNIQUE KEY uk_user_role (user_id, role_code),
  KEY idx_role (role_code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='用户角色关联表';

-- ---------------- 分布式节点与心跳 ----------------
CREATE TABLE IF NOT EXISTS cluster_node (
  id             BIGINT       NOT NULL COMMENT '主键',
  node_code      VARCHAR(64)  NOT NULL COMMENT '节点编码',
  node_name      VARCHAR(128) COMMENT '节点名称',
  node_type      VARCHAR(32)  COMMENT 'CENTRAL/COLLECTOR/STORAGE/ANALYSIS',
  host_ip        VARCHAR(64)  COMMENT '节点IP',
  zone           VARCHAR(64)  COMMENT '可用区',
  endpoint       VARCHAR(255) COMMENT '服务地址',
  status         TINYINT      DEFAULT 0 COMMENT '1在线0离线',
  heartbeat_time DATETIME     COMMENT '最后心跳',
  log_count      BIGINT       DEFAULT 0 COMMENT '累计日志量',
  cpu_usage      INT          COMMENT 'CPU占用%',
  memory_usage   INT          COMMENT '内存占用%',
  version        VARCHAR(32)  COMMENT '版本',
  remark         VARCHAR(500) COMMENT '备注',
  create_time    DATETIME     DEFAULT CURRENT_TIMESTAMP,
  update_time    DATETIME     DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  deleted        BIGINT NOT NULL      DEFAULT 0,
  PRIMARY KEY (id),
  UNIQUE KEY uk_node_code (node_code, deleted),
  KEY idx_status (status),
  KEY idx_deleted_type (deleted, node_type, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='分布式部署节点表';

CREATE TABLE IF NOT EXISTS cluster_heartbeat (
  id           BIGINT       NOT NULL COMMENT '主键',
  node_code    VARCHAR(64)  NOT NULL COMMENT '节点编码',
  cpu_usage    INT          COMMENT 'CPU占用%',
  memory_usage INT          COMMENT '内存占用%',
  log_count    BIGINT       COMMENT '累计日志量',
  status       TINYINT      COMMENT '节点状态',
  detail       VARCHAR(200) COMMENT '心跳摘要',
  create_time  DATETIME     DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  -- 心跳清理（按时间范围 DELETE）与单节点近期心跳
  KEY idx_node_time (node_code, create_time),
  KEY idx_create_time (create_time)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='节点心跳历史表';

-- =====================================================================
-- 存量库幂等升级：查询性能索引
-- 说明：
--   1) 新建库已在建表语句中直接带索引，本段仅用于历史库补齐，可重复执行；
--   2) 索引严格按 Mapper 真实访问路径设计（过滤列在前、排序列在后，InnoDB 隐含主键可满足 id 兜底排序）；
--   3) audit_log 为高写入表，大表加索引会带来较长 DDL 与写放大，请务必在维护窗口执行。
-- =====================================================================
DROP PROCEDURE IF EXISTS nac_upgrade_perf_index;
DELIMITER $$
CREATE PROCEDURE nac_upgrade_perf_index(IN p_table VARCHAR(64), IN p_index VARCHAR(64), IN p_cols VARCHAR(255))
BEGIN
  IF EXISTS (SELECT 1 FROM information_schema.TABLES
             WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = p_table)
     AND NOT EXISTS (SELECT 1 FROM information_schema.STATISTICS
                     WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = p_table AND INDEX_NAME = p_index) THEN
    SET @ddl = CONCAT('ALTER TABLE `', p_table, '` ADD INDEX `', p_index, '` (', p_cols, ')');
    PREPARE st FROM @ddl;
    EXECUTE st;
    DEALLOCATE PREPARE st;
  END IF;
END$$
DELIMITER ;

-- audit_log：列表倒序分页 / 两级分权时间窗 / 主机聚合 / 入库时间扫描
CALL nac_upgrade_perf_index('audit_log','idx_deleted_log_time','deleted, log_time');
CALL nac_upgrade_perf_index('audit_log','idx_user_time','user_name, log_time');
CALL nac_upgrade_perf_index('audit_log','idx_node_time','node_code, log_time');
CALL nac_upgrade_perf_index('audit_log','idx_host_time','host_name, log_time');
CALL nac_upgrade_perf_index('audit_log','idx_create_time','create_time');

-- alert_event：告警列表 / 处置状态 / 危险级别 / 类型统计 / TOP 规则
CALL nac_upgrade_perf_index('alert_event','idx_deleted_event_time','deleted, event_time');
CALL nac_upgrade_perf_index('alert_event','idx_status_time','deleted, status, event_time');
CALL nac_upgrade_perf_index('alert_event','idx_level_time','deleted, threat_level, event_time');
CALL nac_upgrade_perf_index('alert_event','idx_type_time','deleted, alert_type, event_time');
CALL nac_upgrade_perf_index('alert_event','idx_rule_name','rule_name');
CALL nac_upgrade_perf_index('alert_event','idx_user_name','user_name');

-- security_rule / asset
CALL nac_upgrade_perf_index('security_rule','idx_enabled_deleted','enabled, deleted');
CALL nac_upgrade_perf_index('security_rule','idx_deleted_create','deleted, create_time');
CALL nac_upgrade_perf_index('security_rule','idx_rule_type','rule_type');
CALL nac_upgrade_perf_index('security_rule','idx_builtin_deleted','builtin, deleted');
CALL nac_upgrade_perf_index('asset','idx_deleted_risk','deleted, risk_score');
CALL nac_upgrade_perf_index('asset','idx_deleted_lifecycle','deleted, lifecycle_status');
CALL nac_upgrade_perf_index('asset','idx_deleted_level','deleted, classified_level');

-- 采集域
CALL nac_upgrade_perf_index('collect_datasource','idx_deleted_enabled','deleted, enabled');
CALL nac_upgrade_perf_index('collect_datasource','idx_deleted_protocol','deleted, protocol, enabled');
CALL nac_upgrade_perf_index('collect_datasource','idx_deleted_create','deleted, create_time');
CALL nac_upgrade_perf_index('collect_rule','idx_deleted_enabled','deleted, enabled');
CALL nac_upgrade_perf_index('collect_rule','idx_deleted_create','deleted, create_time');
CALL nac_upgrade_perf_index('cloud_account','idx_deleted_provider','deleted, provider, enabled');
CALL nac_upgrade_perf_index('cloud_account','idx_deleted_create','deleted, create_time');
CALL nac_upgrade_perf_index('cloud_resource','idx_deleted_account','deleted, cloud_account_id, collect_status');
CALL nac_upgrade_perf_index('cloud_resource','idx_deleted_last_seen','deleted, last_seen');
CALL nac_upgrade_perf_index('collect_agent','idx_deleted_status','deleted, status');
CALL nac_upgrade_perf_index('collect_agent','idx_deleted_heartbeat','deleted, last_heartbeat');

-- 归档 / 生命周期
CALL nac_upgrade_perf_index('log_archive_manifest','idx_partition_id','partition_date, id');
CALL nac_upgrade_perf_index('log_archive_manifest','idx_status_backup','status, backup_status');
CALL nac_upgrade_perf_index('log_archive_manifest','idx_expire','partition_date, status');
CALL nac_upgrade_perf_index('log_archive_manifest','idx_backup_done_time','backup_status, backup_time');
CALL nac_upgrade_perf_index('asset_lifecycle_log','idx_asset_create_time','asset_id, create_time');
CALL nac_upgrade_perf_index('asset_lifecycle_log','idx_action_create_time','action, create_time');

-- 分析域
CALL nac_upgrade_perf_index('event_chain','idx_deleted_risk_end','deleted, risk_score, end_time');
CALL nac_upgrade_perf_index('event_chain','idx_deleted_create','deleted, create_time');
CALL nac_upgrade_perf_index('behavior_anomaly','idx_deleted_score_time','deleted, deviation_score, event_time');
CALL nac_upgrade_perf_index('behavior_anomaly','idx_deleted_status_dim','deleted, status, dimension');
CALL nac_upgrade_perf_index('behavior_baseline','idx_last_train','last_train_time');

-- 通知 / 溯源 / 响应
CALL nac_upgrade_perf_index('notification_message','idx_deleted_status_create','deleted, status, create_time');
CALL nac_upgrade_perf_index('notification_message','idx_deleted_create','deleted, create_time');
CALL nac_upgrade_perf_index('forensic_query','idx_deleted_create','deleted, create_time');
CALL nac_upgrade_perf_index('response_execution','idx_deleted_create','deleted, create_time');
CALL nac_upgrade_perf_index('response_execution','idx_deleted_status_create','deleted, status, create_time');

-- =====================================================================
-- 存量库幂等升级：audit_log.event_id 唯一键（Kafka 重投/重平衡回放去重）
-- 说明：
--   1) 新库已在建表语句中包含 uk_event_id，本段仅用于历史库补齐，可重复执行；
--   2) 若历史数据已存在重复 event_id，脚本会跳过创建并输出提示（避免 ALTER 直接失败）；
--      可先执行下面 SQL 排查，人工归档/清理重复行后重跑：
--        SELECT event_id, deleted, COUNT(*) AS c FROM audit_log
--         WHERE event_id IS NOT NULL GROUP BY event_id, deleted HAVING c > 1;
--   3) audit_log 为高写入表，加唯一索引请在维护窗口执行（MySQL 8.0 InnoDB 支持 ONLINE DDL）。
-- =====================================================================
DROP PROCEDURE IF EXISTS nac_upgrade_audit_log_event_uk;
DELIMITER $$
CREATE PROCEDURE nac_upgrade_audit_log_event_uk()
BEGIN
  DECLARE v_idx INT DEFAULT 0;
  DECLARE v_dup BIGINT DEFAULT 0;
  SELECT COUNT(*) INTO v_idx FROM information_schema.STATISTICS
   WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'audit_log' AND INDEX_NAME = 'uk_event_id';
  IF v_idx = 0 THEN
    SELECT COUNT(*) INTO v_dup FROM (
      SELECT 1 FROM audit_log
       WHERE event_id IS NOT NULL
       GROUP BY event_id, deleted HAVING COUNT(*) > 1
       LIMIT 1
    ) t;
    IF v_dup = 0 THEN
      ALTER TABLE audit_log ADD UNIQUE KEY uk_event_id (event_id, deleted);
    ELSE
      SELECT '存在重复 event_id，已跳过 uk_event_id 创建；请先清理重复数据后重跑' AS upgrade_warning;
    END IF;
  END IF;
END$$
DELIMITER ;
CALL nac_upgrade_audit_log_event_uk();
DROP PROCEDURE IF EXISTS nac_upgrade_audit_log_event_uk;

-- 合规 / 报表
CALL nac_upgrade_perf_index('compliance_assessment','idx_std_id','standard_code, id');
CALL nac_upgrade_perf_index('report_template','idx_deleted_enabled','deleted, enabled, id');
CALL nac_upgrade_perf_index('report_record','idx_deleted_create','deleted, create_time');
CALL nac_upgrade_perf_index('custom_report','idx_deleted_enabled','deleted, enabled');

-- 集群
CALL nac_upgrade_perf_index('cluster_node','idx_deleted_type','deleted, node_type, id');
CALL nac_upgrade_perf_index('cluster_heartbeat','idx_create_time','create_time');

DROP PROCEDURE IF EXISTS nac_upgrade_perf_index;

-- ---------------- 三权分立：操作日志（监督数据，只增不删） ----------------
CREATE TABLE IF NOT EXISTS operation_log (
  id           BIGINT       NOT NULL COMMENT '主键(雪花)',
  username     VARCHAR(64)  COMMENT '操作人',
  role         VARCHAR(64)  COMMENT '操作时角色(如 ROLE_ADMIN)',
  http_method  VARCHAR(8)   COMMENT 'HTTP方法 POST/PUT/DELETE',
  uri          VARCHAR(200) COMMENT '请求路径',
  params       TEXT         COMMENT '请求参数(敏感字段脱敏)',
  result_code  INT          COMMENT '业务结果码',
  http_status  INT          COMMENT 'HTTP状态码',
  client_ip    VARCHAR(64)  COMMENT '来源IP',
  cost_ms      INT          COMMENT '耗时毫秒',
  success      TINYINT      DEFAULT 1 COMMENT '1成功 0失败',
  create_time  DATETIME     DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_op_user (username, create_time),
  KEY idx_op_time (create_time)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='操作日志(三权分立监督,不可篡改)';

-- ============================================================
-- P0 威胁情报（IOC / 情报源 / 命中记录）与 ATT&CK 映射
-- ============================================================

-- ---------------- IOC 指标表 ----------------
CREATE TABLE IF NOT EXISTS threat_ioc (
  id           BIGINT       NOT NULL COMMENT '主键(雪花)',
  ioc_type     VARCHAR(16)  NOT NULL COMMENT 'ip/domain/url/hash/md5/sha256',
  ioc_value    VARCHAR(512) NOT NULL COMMENT '指标值(小写归一化,domain去协议)',
  confidence   INT          DEFAULT 50 COMMENT '置信度0-100,命中阈值按此过滤',
  severity     TINYINT      DEFAULT 3 COMMENT '严重程度1-5',
  source       VARCHAR(64)  COMMENT '来源: abuse.ch/urlhaus, manual, otx...',
  attack_tactic VARCHAR(64) COMMENT 'ATT&CK战术(如Command-and-Control)',
  tags         VARCHAR(500) COMMENT '标签逗号分隔',
  expire_time  DATETIME     COMMENT '过期时间,NULL永不过期',
  description  VARCHAR(500) COMMENT '描述',
  enabled      TINYINT      DEFAULT 1 COMMENT '是否启用',
  hit_count    BIGINT       DEFAULT 0 COMMENT '命中次数',
  last_hit_time DATETIME    COMMENT '最近命中时间',
  create_time  DATETIME     DEFAULT CURRENT_TIMESTAMP,
  update_time  DATETIME     DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  deleted      BIGINT NOT NULL DEFAULT 0 COMMENT '逻辑删除(0存活,删除时为id)',
  PRIMARY KEY (id),
  UNIQUE KEY uk_type_value (ioc_type, ioc_value, deleted),
  KEY idx_type_enabled (ioc_type, enabled, deleted),
  KEY idx_expire (expire_time),
  KEY idx_source (source)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='威胁情报IOC指标表';

-- ---------------- 情报源配置表 ----------------
CREATE TABLE IF NOT EXISTS threat_feed (
  id           BIGINT       NOT NULL COMMENT '主键(雪花)',
  feed_code    VARCHAR(64)  NOT NULL COMMENT '情报源编码: URLHAUS/FEODO/SSLBL/CISA_KEV/OTX/ABUSEIPDB/CUSTOM',
  feed_name    VARCHAR(128) COMMENT '情报源名称',
  feed_url     VARCHAR(500) COMMENT '拉取地址(必须走SsrfSafeHttpClient校验)',
  feed_format  VARCHAR(16)  COMMENT 'csv/json/text/stix',
  ioc_type     VARCHAR(16)  COMMENT '产出IOC类型',
  auth_header  VARCHAR(1024) COMMENT '鉴权头(AES-256-GCM密文存储,仅填key的源使用)',
  enabled      TINYINT      DEFAULT 0 COMMENT '默认关闭,需显式启用并确认出站白名单放通',
  pull_interval_min INT     DEFAULT 1440 COMMENT '拉取间隔分钟',
  last_pull_time DATETIME   COMMENT '最近拉取时间',
  last_status  VARCHAR(32)  COMMENT 'OK/FAILED/SKIPPED',
  last_count   INT          COMMENT '最近拉取条数',
  description  VARCHAR(500) COMMENT '说明',
  create_time  DATETIME     DEFAULT CURRENT_TIMESTAMP,
  update_time  DATETIME     DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  deleted      BIGINT NOT NULL DEFAULT 0 COMMENT '逻辑删除',
  PRIMARY KEY (id),
  UNIQUE KEY uk_feed_code (feed_code, deleted),
  KEY idx_enabled (enabled, deleted)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='威胁情报源配置表';

-- ---------------- IOC 命中记录表 ----------------
CREATE TABLE IF NOT EXISTS ioc_hit (
  id           BIGINT       NOT NULL COMMENT '主键(雪花)',
  ioc_id       BIGINT       COMMENT '命中的IOC id',
  ioc_type     VARCHAR(16)  COMMENT 'IOC类型',
  ioc_value    VARCHAR(512) COMMENT '命中的IOC值',
  event_id     VARCHAR(64)  COMMENT '关联日志eventId',
  source_ip    VARCHAR(64)  COMMENT '日志来源IP',
  dest_ip      VARCHAR(64)  COMMENT '日志目的IP',
  user_name    VARCHAR(64)  COMMENT '账号',
  host_name    VARCHAR(128) COMMENT '主机',
  hit_field    VARCHAR(32)  COMMENT '命中字段: sourceIp/destIp/userName/hostName/url',
  risk_score   INT          COMMENT '命中时风险分',
  alert_id     BIGINT       COMMENT '提权生成的告警id(去重时为0)',
  dedup        TINYINT      DEFAULT 0 COMMENT '1表示命中但被去重窗口抑制',
  event_time   DATETIME     COMMENT '日志事件时间',
  create_time  DATETIME     DEFAULT CURRENT_TIMESTAMP,
  deleted      BIGINT NOT NULL DEFAULT 0 COMMENT '逻辑删除',
  PRIMARY KEY (id),
  KEY idx_ioc_time (ioc_id, create_time),
  KEY idx_event (event_id),
  KEY idx_time (create_time)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='IOC命中记录表(取证留痕)';

-- ---------------- 存量表幂等扩展：规则 ATT&CK 映射字段 ----------------
SET @c = (SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='security_rule' AND COLUMN_NAME='attack_tactic');
SET @s = IF(@c=0, 'ALTER TABLE security_rule ADD COLUMN attack_tactic VARCHAR(64) COMMENT ''ATT&CK战术(如Credential-Access)'' AFTER rule_category', 'SELECT 1');
PREPARE st FROM @s; EXECUTE st; DEALLOCATE PREPARE st;
SET @c = (SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='security_rule' AND COLUMN_NAME='attack_technique');
SET @s = IF(@c=0, 'ALTER TABLE security_rule ADD COLUMN attack_technique VARCHAR(32) COMMENT ''ATT&CK技术编号(如T1110)'' AFTER attack_tactic', 'SELECT 1');
PREPARE st FROM @s; EXECUTE st; DEALLOCATE PREPARE st;
SET @c = (SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='security_rule' AND COLUMN_NAME='attack_tactic_name');
SET @s = IF(@c=0, 'ALTER TABLE security_rule ADD COLUMN attack_tactic_name VARCHAR(64) COMMENT ''ATT&CK战术中文名'' AFTER attack_technique', 'SELECT 1');
PREPARE st FROM @s; EXECUTE st; DEALLOCATE PREPARE st;
SET @c = (SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='security_rule' AND COLUMN_NAME='attack_tactic');
SET @s = IF(@c=0, 'CREATE INDEX idx_attack_tactic ON security_rule(attack_tactic)', 'SELECT 1');
PREPARE st FROM @s; EXECUTE st; DEALLOCATE PREPARE st;

-- ---------------- 内置情报源种子（默认关闭,启用前须放通出站白名单） ----------------
-- 均为免key/无需注册的公开源；id 用固定负数段避免与雪花ID冲突
INSERT INTO threat_feed (id, feed_code, feed_name, feed_url, feed_format, ioc_type, enabled, pull_interval_min, description)
SELECT -1, 'URLHAUS', 'abuse.ch URLhaus 恶意URL', 'https://urlhaus.abuse.ch/downloads/csv_recent/', 'csv', 'url', 0, 1440, '免key无限制;启用前须在egress白名单放通 urlhaus.abuse.ch'
WHERE NOT EXISTS (SELECT 1 FROM threat_feed WHERE feed_code='URLHAUS');
INSERT INTO threat_feed (id, feed_code, feed_name, feed_url, feed_format, ioc_type, enabled, pull_interval_min, description)
SELECT -2, 'FEODO', 'abuse.ch Feodo 木马C2 IP', 'https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt', 'text', 'ip', 0, 720, '免key无限制;放通 feodotracker.abuse.ch'
WHERE NOT EXISTS (SELECT 1 FROM threat_feed WHERE feed_code='FEODO');
INSERT INTO threat_feed (id, feed_code, feed_name, feed_url, feed_format, ioc_type, enabled, pull_interval_min, description)
SELECT -3, 'SSLBL', 'abuse.ch SSL Blacklist 恶意IP', 'https://sslbl.abuse.ch/blacklist/sslipblacklist.csv', 'csv', 'ip', 0, 720, '免key无限制;放通 sslbl.abuse.ch'
WHERE NOT EXISTS (SELECT 1 FROM threat_feed WHERE feed_code='SSLBL');
INSERT INTO threat_feed (id, feed_code, feed_name, feed_url, feed_format, ioc_type, enabled, pull_interval_min, description)
SELECT -4, 'CISA_KEV', 'CISA 已知利用漏洞', 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json', 'json', 'url', 0, 1440, '免key无限制;放通 www.cisa.gov'
WHERE NOT EXISTS (SELECT 1 FROM threat_feed WHERE feed_code='CISA_KEV');
INSERT INTO threat_feed (id, feed_code, feed_name, feed_url, feed_format, ioc_type, enabled, pull_interval_min, description)
SELECT -5, 'OTX', 'AlienVault OTX 社区IOC(需填key)', 'https://otx.alienvault.com/api/v1/pulses/subscribed', 'json', 'ip', 0, 1440, '免费注册key,30req/min;需在页面填鉴权头'
WHERE NOT EXISTS (SELECT 1 FROM threat_feed WHERE feed_code='OTX');

-- ============================================================
-- R2 检测工程与事件运营：事件中心 / 时间线 / 误报抑制 / 告警反馈
-- ============================================================

-- ---------------- 安全事件表（Incident/Case） ----------------
CREATE TABLE IF NOT EXISTS security_incident (
  id            BIGINT       NOT NULL COMMENT '主键(雪花)',
  incident_no   VARCHAR(32)  NOT NULL COMMENT '事件编号 INC-yyyyMMdd-xxxxxx',
  title         VARCHAR(200) COMMENT '事件标题',
  severity      TINYINT      DEFAULT 3 COMMENT '严重度1-5(取关联告警最高级)',
  status        VARCHAR(16)  NOT NULL DEFAULT 'NEW' COMMENT 'NEW/IN_PROGRESS/CLOSED/FALSE_POSITIVE',
  assignee      VARCHAR(64)  COMMENT '责任人',
  rule_family   VARCHAR(64)  COMMENT '规则族(告警类型)',
  attack_tactic VARCHAR(64)  COMMENT 'ATT&CK战术',
  source_ip     VARCHAR(64)  COMMENT '主实体:源IP',
  user_name     VARCHAR(64)  COMMENT '主实体:账号',
  asset_name    VARCHAR(128) COMMENT '主实体:资产',
  alert_count   INT          DEFAULT 1 COMMENT '归并告警数',
  first_alert_time DATETIME  COMMENT '首条告警时间',
  last_alert_time  DATETIME  COMMENT '最近告警时间',
  sla_due_time  DATETIME     COMMENT 'SLA截止时间',
  close_remark  VARCHAR(1000) COMMENT '闭环备注',
  closed_by     VARCHAR(64)  COMMENT '闭环人',
  close_time    DATETIME     COMMENT '闭环时间',
  create_time   DATETIME     DEFAULT CURRENT_TIMESTAMP,
  update_time   DATETIME     DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  deleted       BIGINT       NOT NULL DEFAULT 0 COMMENT '逻辑删除(0存活)',
  PRIMARY KEY (id),
  UNIQUE KEY uk_incident_no (incident_no, deleted),
  KEY idx_status_last (deleted, status, last_alert_time),
  KEY idx_assignee (deleted, assignee),
  KEY idx_entity_ip (deleted, source_ip),
  KEY idx_entity_user (deleted, user_name),
  KEY idx_create (deleted, create_time)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='安全事件表(告警归并/工单流转)';

-- ---------------- 事件时间线表 ----------------
CREATE TABLE IF NOT EXISTS incident_timeline (
  id           BIGINT       NOT NULL COMMENT '主键(雪花)',
  incident_id  BIGINT       NOT NULL COMMENT '事件ID',
  item_type    VARCHAR(16)  NOT NULL COMMENT 'ALERT/NOTE/STATUS/ASSIGN',
  ref_id       BIGINT       COMMENT '关联对象ID(如告警ID)',
  content      VARCHAR(1000) COMMENT '内容',
  operator     VARCHAR(64)  COMMENT '操作人(system=系统自动)',
  create_time  DATETIME     DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_incident_time (incident_id, create_time, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='事件时间线(不可变留痕)';

-- ---------------- 告警抑制规则表 ----------------
CREATE TABLE IF NOT EXISTS alert_suppression (
  id           BIGINT       NOT NULL COMMENT '主键(雪花)',
  name         VARCHAR(128) NOT NULL COMMENT '抑制规则名称',
  rule_id      BIGINT       COMMENT '限定规则ID(空=任意)',
  rule_code    VARCHAR(64)  COMMENT '限定规则编码(空=任意)',
  source_ip    VARCHAR(64)  COMMENT '限定源IP(空=任意)',
  user_name    VARCHAR(64)  COMMENT '限定账号(空=任意)',
  asset_name   VARCHAR(128) COMMENT '限定资产(空=任意)',
  reason       VARCHAR(500) COMMENT '抑制原因',
  expire_time  DATETIME     NOT NULL COMMENT '过期时间(必须晚于当前)',
  enabled      TINYINT      DEFAULT 1 COMMENT '是否启用',
  created_by   VARCHAR(64)  COMMENT '创建人',
  suppressed_count BIGINT   DEFAULT 0 COMMENT '累计抑制告警数',
  create_time  DATETIME     DEFAULT CURRENT_TIMESTAMP,
  update_time  DATETIME     DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  deleted      BIGINT       NOT NULL DEFAULT 0 COMMENT '逻辑删除(0存活)',
  PRIMARY KEY (id),
  KEY idx_enabled_expire (deleted, enabled, expire_time)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='告警抑制规则表(误报治理)';

-- ---------------- 存量表幂等扩展：alert_event 归并/反馈字段 ----------------
SET @c = (SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='alert_event' AND COLUMN_NAME='incident_id');
SET @s = IF(@c=0, 'ALTER TABLE alert_event ADD COLUMN incident_id BIGINT COMMENT ''归并到的安全事件ID'' AFTER status', 'SELECT 1');
PREPARE st FROM @s; EXECUTE st; DEALLOCATE PREPARE st;
SET @c = (SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='alert_event' AND COLUMN_NAME='feedback');
SET @s = IF(@c=0, 'ALTER TABLE alert_event ADD COLUMN feedback VARCHAR(16) COMMENT ''人工反馈:TRUE_POSITIVE/FALSE_POSITIVE'' AFTER incident_id', 'SELECT 1');
PREPARE st FROM @s; EXECUTE st; DEALLOCATE PREPARE st;
SET @c = (SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='alert_event' AND COLUMN_NAME='feedback_by');
SET @s = IF(@c=0, 'ALTER TABLE alert_event ADD COLUMN feedback_by VARCHAR(64) COMMENT ''反馈人'' AFTER feedback', 'SELECT 1');
PREPARE st FROM @s; EXECUTE st; DEALLOCATE PREPARE st;
SET @c = (SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='alert_event' AND COLUMN_NAME='feedback_time');
SET @s = IF(@c=0, 'ALTER TABLE alert_event ADD COLUMN feedback_time DATETIME COMMENT ''反馈时间'' AFTER feedback_by', 'SELECT 1');
PREPARE st FROM @s; EXECUTE st; DEALLOCATE PREPARE st;
SET @c = (SELECT COUNT(*) FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='alert_event' AND INDEX_NAME='idx_incident');
SET @s = IF(@c=0, 'CREATE INDEX idx_incident ON alert_event(incident_id)', 'SELECT 1');
PREPARE st FROM @s; EXECUTE st; DEALLOCATE PREPARE st;
SET @c = (SELECT COUNT(*) FROM information_schema.STATISTICS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='alert_event' AND INDEX_NAME='idx_rule_time');
SET @s = IF(@c=0, 'CREATE INDEX idx_rule_time ON alert_event(deleted, rule_name, create_time)', 'SELECT 1');
PREPARE st FROM @s; EXECUTE st; DEALLOCATE PREPARE st;

-- ============ R3 UEBA 与实体风险 ============

-- ---------------- UEBA 行为模型元数据表（参数落库、训练审计） ----------------
CREATE TABLE IF NOT EXISTS ueba_model (
  id                 BIGINT       NOT NULL COMMENT '主键',
  model_code         VARCHAR(40)  NOT NULL COMMENT '模型编码 PEER_GROUP/SEASONAL_EWMA/FIRST_SEEN/RARE_COMBO',
  model_name         VARCHAR(64)  COMMENT '模型名称',
  model_type         VARCHAR(32)  COMMENT '模型类型',
  enabled            TINYINT      NOT NULL DEFAULT 1 COMMENT '是否启用 1启用 0停用',
  status             VARCHAR(16)  NOT NULL DEFAULT 'UNTRAINED' COMMENT '状态 UNTRAINED/COLD_START/READY/FAILED',
  params_json        VARCHAR(1024) COMMENT '模型参数 JSON（阈值/权重等，可审计）',
  sample_count       BIGINT       DEFAULT 0 COMMENT '训练样本量',
  state_count        INT          DEFAULT 0 COMMENT '训练产出的状态条数',
  version            INT          NOT NULL DEFAULT 0 COMMENT '训练版本号，每次训练+1',
  train_window_start DATETIME     COMMENT '本次训练窗口起点',
  train_window_end   DATETIME     COMMENT '本次训练窗口终点',
  trained_at         DATETIME     COMMENT '最近训练时间',
  trained_by         VARCHAR(64)  COMMENT '训练触发人（用户名或 SCHEDULER/INIT）',
  remark             VARCHAR(255) COMMENT '训练结果说明（冷启动/失败原因）',
  create_time        DATETIME     DEFAULT CURRENT_TIMESTAMP,
  update_time        DATETIME     DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  deleted            BIGINT       NOT NULL DEFAULT 0 COMMENT '逻辑删除(0存活)',
  PRIMARY KEY (id),
  UNIQUE KEY uk_model_code (model_code, deleted)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='UEBA 行为模型元数据表';

-- ---------------- UEBA 模型状态表（基线参数/首次出现/稀有统计） ----------------
CREATE TABLE IF NOT EXISTS ueba_model_state (
  id           BIGINT       NOT NULL COMMENT '主键',
  model_code   VARCHAR(40)  NOT NULL COMMENT '模型编码',
  entity_type  VARCHAR(16)  NOT NULL COMMENT '状态主体类型 GROUP/USER/HOST',
  entity_value VARCHAR(128) NOT NULL COMMENT '主体标识（用户/主机/分组名）',
  feature      VARCHAR(48)  NOT NULL COMMENT '特征名',
  bucket       VARCHAR(128) NOT NULL DEFAULT '' COMMENT '分桶（小时/主机/IP/进程/端口等）',
  stat_mean    DOUBLE       COMMENT '统计均值（或出现次数）',
  stat_var     DOUBLE       COMMENT '统计方差（或该主体总量）',
  sample_count BIGINT       DEFAULT 0 COMMENT '样本数',
  state_json   VARCHAR(1024) COMMENT '扩展状态 JSON',
  last_time    DATETIME     COMMENT '状态最近观测时间',
  create_time  DATETIME     DEFAULT CURRENT_TIMESTAMP,
  update_time  DATETIME     DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  deleted      BIGINT       NOT NULL DEFAULT 0 COMMENT '逻辑删除(0存活)',
  PRIMARY KEY (id),
  UNIQUE KEY uk_model_state (model_code, entity_type, entity_value, feature, bucket, deleted),
  KEY idx_model_entity (model_code, entity_type, entity_value)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='UEBA 模型状态表';

-- ---------------- 实体风险快照表（每次重算覆盖写，保留最新视图） ----------------
CREATE TABLE IF NOT EXISTS entity_risk_snapshot (
  id                BIGINT       NOT NULL COMMENT '主键',
  entity_type       VARCHAR(16)  NOT NULL COMMENT '实体类型 USER/HOST/IP/ASSET',
  entity_value      VARCHAR(128) NOT NULL COMMENT '实体标识',
  risk_score        INT          NOT NULL DEFAULT 0 COMMENT '综合风险分 0-100',
  risk_level        VARCHAR(16)  COMMENT '风险等级 CRITICAL/HIGH/MEDIUM/LOW/INFO',
  alert_score       DOUBLE       DEFAULT 0 COMMENT '告警因子得分（已衰减）',
  ioc_score         DOUBLE       DEFAULT 0 COMMENT '威胁情报因子得分（已衰减）',
  behavior_score    DOUBLE       DEFAULT 0 COMMENT '行为异常因子得分（已衰减）',
  response_score    DOUBLE       DEFAULT 0 COMMENT '响应动作因子得分（已衰减）',
  propagation_score DOUBLE       DEFAULT 0 COMMENT '风险传播因子得分（一跳）',
  factors_json      TEXT         COMMENT '因子明细 JSON（类型/原始分/衰减后分/计数/说明）',
  alert_count       INT          DEFAULT 0 COMMENT '窗口内告警数',
  ioc_count         INT          DEFAULT 0 COMMENT '窗口内情报命中数',
  anomaly_count     INT          DEFAULT 0 COMMENT '窗口内行为异常数',
  response_count    INT          DEFAULT 0 COMMENT '窗口内响应动作数',
  last_signal_time  DATETIME     COMMENT '窗口内最近信号时间',
  calc_time         DATETIME     COMMENT '本次风险计算批次时间',
  create_time       DATETIME     DEFAULT CURRENT_TIMESTAMP,
  update_time       DATETIME     DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  deleted           BIGINT       NOT NULL DEFAULT 0 COMMENT '逻辑删除(0存活)',
  PRIMARY KEY (id),
  UNIQUE KEY uk_risk_entity (entity_type, entity_value, deleted),
  KEY idx_risk_score (deleted, risk_score, calc_time),
  KEY idx_risk_calc (calc_time)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='实体风险快照表';

-- ============ R4 SOAR 剧本编排 ============

-- ---------------- 动作目录扩展：response_action 增加动作类型/风险级别/参数 ----------------
SET @c = (SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='response_action' AND COLUMN_NAME='action_type');
SET @s = IF(@c=0, 'ALTER TABLE response_action ADD COLUMN action_type VARCHAR(32) NOT NULL DEFAULT ''WEBHOOK'' COMMENT ''动作类型 WEBHOOK/BLOCK_IP/DISABLE_ACCOUNT/ISOLATE_HOST/NOTIFY/CREATE_TICKET''', 'SELECT 1');
PREPARE st FROM @s; EXECUTE st; DEALLOCATE PREPARE st;
SET @c = (SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='response_action' AND COLUMN_NAME='risk_level');
SET @s = IF(@c=0, 'ALTER TABLE response_action ADD COLUMN risk_level VARCHAR(16) NOT NULL DEFAULT ''LOW'' COMMENT ''风险级别 LOW/MEDIUM/HIGH（HIGH 执行前需人工审批）''', 'SELECT 1');
PREPARE st FROM @s; EXECUTE st; DEALLOCATE PREPARE st;
SET @c = (SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='response_action' AND COLUMN_NAME='params_json');
SET @s = IF(@c=0, 'ALTER TABLE response_action ADD COLUMN params_json VARCHAR(1000) COMMENT ''动作参数 JSON（如封禁时长/通知接收人）''', 'SELECT 1');
PREPARE st FROM @s; EXECUTE st; DEALLOCATE PREPARE st;

-- ---------------- SOAR 剧本定义表 ----------------
CREATE TABLE IF NOT EXISTS soar_playbook (
  id                 BIGINT       NOT NULL COMMENT '主键',
  playbook_code      VARCHAR(64)  NOT NULL COMMENT '剧本编码',
  name               VARCHAR(128) NOT NULL COMMENT '剧本名称',
  description        VARCHAR(500) COMMENT '说明',
  graph_json         MEDIUMTEXT   NOT NULL COMMENT 'DAG 定义 JSON（nodes + start）',
  trigger_min_level  TINYINT      COMMENT '自动触发最低威胁等级 1-5（空=不自动触发）',
  trigger_alert_type VARCHAR(200) COMMENT '自动触发事件类型，逗号分隔，空=全部',
  auto_execute       TINYINT      NOT NULL DEFAULT 0 COMMENT '告警命中后是否自动执行 1是 0否',
  dry_run            TINYINT      NOT NULL DEFAULT 0 COMMENT '演练模式 1只记录不执行 0真实执行',
  enabled            TINYINT      NOT NULL DEFAULT 1 COMMENT '是否启用 1/0',
  timeout_seconds    INT          NOT NULL DEFAULT 3600 COMMENT '执行级超时秒（0=不限）',
  version            INT          NOT NULL DEFAULT 1 COMMENT '每次保存+1',
  created_by         VARCHAR(64)  COMMENT '创建人',
  create_time        DATETIME     DEFAULT CURRENT_TIMESTAMP,
  update_time        DATETIME     DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  deleted            BIGINT       NOT NULL DEFAULT 0 COMMENT '逻辑删除(0存活)',
  PRIMARY KEY (id),
  UNIQUE KEY uk_playbook_code (playbook_code, deleted),
  KEY idx_playbook_auto (deleted, enabled, auto_execute)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='SOAR 剧本定义表';

-- ---------------- SOAR 剧本执行表 ----------------
CREATE TABLE IF NOT EXISTS soar_execution (
  id                  BIGINT       NOT NULL COMMENT '主键',
  playbook_id         BIGINT       COMMENT '剧本ID',
  playbook_code       VARCHAR(64)  NOT NULL COMMENT '剧本编码（快照）',
  playbook_name       VARCHAR(128) COMMENT '剧本名称（快照）',
  alert_id            BIGINT       COMMENT '触发告警ID',
  trigger_type        VARCHAR(16)  NOT NULL DEFAULT 'MANUAL' COMMENT 'AUTO/MANUAL/SUBPB',
  status              VARCHAR(24)  NOT NULL DEFAULT 'RUNNING' COMMENT 'RUNNING/WAITING/WAITING_APPROVAL/SUCCEEDED/FAILED/CANCELLED',
  dry_run             TINYINT      NOT NULL DEFAULT 0 COMMENT '演练模式 1只记录不执行',
  context_json        TEXT         COMMENT '执行上下文（告警变量与节点输出）',
  runtime_json        TEXT         COMMENT '引擎游标/已审批节点/补偿栈/子流程状态',
  error_msg           VARCHAR(500) COMMENT '失败原因',
  operator            VARCHAR(64)  COMMENT '触发人（SYSTEM=告警自动触发）',
  parent_execution_id BIGINT       COMMENT '父执行ID（子流程）',
  parent_node_key     VARCHAR(64)  COMMENT '父执行中调用子流程的节点',
  depth               INT          NOT NULL DEFAULT 0 COMMENT '嵌套深度（子流程）',
  resume_at           DATETIME     COMMENT 'WAIT 节点恢复时间',
  deadline            DATETIME     COMMENT '执行级超时截止时间',
  started_at          DATETIME     COMMENT '开始时间',
  finished_at         DATETIME     COMMENT '结束时间',
  duration_ms         BIGINT       COMMENT '耗时毫秒',
  create_time         DATETIME     DEFAULT CURRENT_TIMESTAMP,
  update_time         DATETIME     DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  deleted             BIGINT       NOT NULL DEFAULT 0 COMMENT '逻辑删除(0存活)',
  PRIMARY KEY (id),
  KEY idx_exec_status (deleted, status, update_time),
  KEY idx_exec_playbook (deleted, playbook_code, create_time),
  KEY idx_exec_alert (alert_id),
  KEY idx_exec_parent (parent_execution_id),
  KEY idx_exec_due_wait (status, resume_at),
  KEY idx_exec_due_timeout (status, deadline)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='SOAR 剧本执行表';

-- ---------------- SOAR 节点执行记录表（执行轨迹） ----------------
CREATE TABLE IF NOT EXISTS soar_node_run (
  id           BIGINT       NOT NULL COMMENT '主键',
  execution_id BIGINT       NOT NULL COMMENT '执行ID',
  node_key     VARCHAR(64)  NOT NULL COMMENT '节点 key',
  node_type    VARCHAR(24)  NOT NULL COMMENT '节点类型 CONDITION/ACTION/APPROVAL/WAIT/PARALLEL/SUBPLAYBOOK/COMPENSATE',
  node_name    VARCHAR(128) COMMENT '节点名称',
  status       VARCHAR(24)  NOT NULL COMMENT 'RUNNING/WAITING/WAITING_APPROVAL/SUCCEEDED/FAILED/SKIPPED/REJECTED/TIMED_OUT/CANCELLED',
  attempt      INT          NOT NULL DEFAULT 1 COMMENT '动作尝试次数（含重试）',
  input_json   TEXT         COMMENT '输入（条件表达式/动作类型/计划请求）',
  output_json  TEXT         COMMENT '输出（分支结果/响应摘要/审批意见）',
  error_msg    VARCHAR(500) COMMENT '错误信息',
  resume_at    DATETIME     COMMENT 'WAIT 恢复时间',
  started_at   DATETIME     COMMENT '节点开始时间',
  finished_at  DATETIME     COMMENT '节点结束时间',
  duration_ms  INT          COMMENT '耗时毫秒',
  create_time  DATETIME     DEFAULT CURRENT_TIMESTAMP,
  update_time  DATETIME     DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  deleted      BIGINT       NOT NULL DEFAULT 0 COMMENT '逻辑删除(0存活)',
  PRIMARY KEY (id),
  KEY idx_node_exec (execution_id, create_time),
  KEY idx_node_exec_key (execution_id, node_key, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='SOAR 节点执行记录表';

-- ---------------- SOAR 审批记录表 ----------------
CREATE TABLE IF NOT EXISTS soar_approval (
  id           BIGINT       NOT NULL COMMENT '主键',
  execution_id BIGINT       NOT NULL COMMENT '执行ID',
  node_run_id  BIGINT       COMMENT '节点执行记录ID',
  node_key     VARCHAR(64)  NOT NULL COMMENT '审批所在节点 key',
  playbook_code VARCHAR(64) COMMENT '剧本编码',
  action_name  VARCHAR(128) COMMENT '待审批动作名称',
  target       VARCHAR(255) COMMENT '操作对象（IP/账号/主机）',
  reason       VARCHAR(500) COMMENT '审批说明',
  risk_level   VARCHAR(16)  COMMENT '风险级别',
  status       VARCHAR(16)  NOT NULL DEFAULT 'PENDING' COMMENT 'PENDING/APPROVED/REJECTED/EXPIRED/CANCELLED',
  requested_by VARCHAR(64)  COMMENT '申请人',
  decided_by   VARCHAR(64)  COMMENT '审批人',
  decide_remark VARCHAR(500) COMMENT '审批意见',
  decide_time  DATETIME     COMMENT '审批时间',
  expire_time  DATETIME     COMMENT '审批截止时间',
  create_time  DATETIME     DEFAULT CURRENT_TIMESTAMP,
  update_time  DATETIME     DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  deleted      BIGINT       NOT NULL DEFAULT 0 COMMENT '逻辑删除(0存活)',
  PRIMARY KEY (id),
  KEY idx_appr_status (deleted, status, create_time),
  KEY idx_appr_exec (execution_id),
  KEY idx_appr_expire (status, expire_time)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='SOAR 审批记录表';

-- ============ 存量库幂等补齐：sys_user MFA/改密字段 + 用户历史密码表 ============
-- 说明：以上 sys_user 的 CREATE TABLE 已含这些列，老库升级时需按列补齐；历史密码表同理。
CREATE TABLE IF NOT EXISTS sys_user_password_history (
  id            BIGINT       NOT NULL COMMENT '主键',
  user_id       BIGINT       NOT NULL COMMENT '用户ID',
  password_hash VARCHAR(200) NOT NULL COMMENT '历史密码哈希(BCrypt)',
  create_time   DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_pwd_hist_user (user_id, create_time)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='用户历史密码哈希表';

SET @c = (SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='sys_user' AND COLUMN_NAME='mfa_enabled');
SET @s = IF(@c=0, 'ALTER TABLE sys_user ADD COLUMN mfa_enabled TINYINT DEFAULT 0 COMMENT ''MFA双因素认证开关 1启用0未启用(等保三级身份鉴别)'' AFTER status', 'SELECT 1');
PREPARE st FROM @s; EXECUTE st; DEALLOCATE PREPARE st;
SET @c = (SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='sys_user' AND COLUMN_NAME='mfa_secret');
SET @s = IF(@c=0, 'ALTER TABLE sys_user ADD COLUMN mfa_secret VARCHAR(128) COMMENT ''TOTP密钥(Base32),后端持有绝不下发前端'' AFTER mfa_enabled', 'SELECT 1');
PREPARE st FROM @s; EXECUTE st; DEALLOCATE PREPARE st;
SET @c = (SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='sys_user' AND COLUMN_NAME='mfa_recovery_hash');
SET @s = IF(@c=0, 'ALTER TABLE sys_user ADD COLUMN mfa_recovery_hash JSON COMMENT ''一次性恢复码SHA-256摘要数组,用后即销'' AFTER mfa_secret', 'SELECT 1');
PREPARE st FROM @s; EXECUTE st; DEALLOCATE PREPARE st;
SET @c = (SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='sys_user' AND COLUMN_NAME='password_update_time');
SET @s = IF(@c=0, 'ALTER TABLE sys_user ADD COLUMN password_update_time DATETIME COMMENT ''最近一次设置/修改密码时间(用于定期更换判定)''', 'SELECT 1');
PREPARE st FROM @s; EXECUTE st; DEALLOCATE PREPARE st;
SET @c = (SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='sys_user' AND COLUMN_NAME='password_must_change');
SET @s = IF(@c=0, 'ALTER TABLE sys_user ADD COLUMN password_must_change TINYINT DEFAULT 0 COMMENT ''下次登录必须修改密码 1是0否'' AFTER password_update_time', 'SELECT 1');
PREPARE st FROM @s; EXECUTE st; DEALLOCATE PREPARE st;

-- ============ R5 第一阶段：类 SPL 保存检索 / 定时检索（幂等追加） ============
-- 容量估算：saved_search 单条约 1KB（管道语句+条件JSON），1000 条约 1MB；
-- scheduled_search 单条约 0.5KB，500 条约 0.25MB；
-- scheduled_search_run 单条约 0.4KB，500 任务 × 24 次/天 × 365 天 ≈ 438 万条 ≈ 1.8GB，
-- 需按 retention 策略定期归档/清理（定时检索默认 30s 轮询，实际执行次数由各任务 cron 决定）。
CREATE TABLE IF NOT EXISTS saved_search (
  id          BIGINT       NOT NULL COMMENT '主键',
  name        VARCHAR(100) NOT NULL COMMENT '检索名称',
  pipe_query  TEXT         NOT NULL COMMENT '类SPL管道语句（保存前已解析校验）',
  query_json  TEXT         COMMENT '基础检索条件JSON',
  created_by  VARCHAR(64)  COMMENT '创建人',
  creator_scope VARCHAR(16) COMMENT '创建者数据范围快照 ALL/NODE/SELF',
  node_code   VARCHAR(64)  COMMENT '创建者节点编码快照',
  create_time DATETIME     DEFAULT CURRENT_TIMESTAMP,
  update_time DATETIME     DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  deleted     BIGINT       NOT NULL DEFAULT 0 COMMENT '逻辑删除(0存活)',
  PRIMARY KEY (id),
  KEY idx_saved_created (deleted, create_time),
  KEY idx_saved_owner (deleted, created_by),
  KEY idx_saved_node (deleted, node_code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='R5保存的检索';

CREATE TABLE IF NOT EXISTS scheduled_search (
  id           BIGINT       NOT NULL COMMENT '主键',
  saved_id     BIGINT       NOT NULL COMMENT 'saved_search.id',
  name         VARCHAR(100) NOT NULL COMMENT '任务名称',
  cron         VARCHAR(100) NOT NULL COMMENT 'cron表达式(Spring 6字段)',
  enabled      TINYINT      NOT NULL DEFAULT 1 COMMENT '1启用0停用',
  notify_mode  VARCHAR(16)  NOT NULL DEFAULT 'NONE' COMMENT 'ALERT=命中生成告警/NONE=仅留痕',
  owner        VARCHAR(64)  COMMENT '创建人',
  creator_scope VARCHAR(16) COMMENT '创建者数据范围快照 ALL/NODE/SELF',
  node_code    VARCHAR(64)  COMMENT '创建者节点编码快照',
  next_run_at  DATETIME     NOT NULL COMMENT '下次执行时间（条件更新抢占）',
  last_run_at  DATETIME     COMMENT '最近执行时间',
  lease_until  DATETIME     NULL COMMENT '执行租约截止时间（崩溃后到期可被重新抢占）',
  claim_token  VARCHAR(64)  NULL COMMENT '本次抢占令牌（finish 必须匹配）',
  version      INT          NOT NULL DEFAULT 0 COMMENT '乐观版本号',
  create_time  DATETIME     DEFAULT CURRENT_TIMESTAMP,
  update_time  DATETIME     DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  deleted      BIGINT       NOT NULL DEFAULT 0 COMMENT '逻辑删除(0存活)',
  PRIMARY KEY (id),
  KEY idx_sched_due (deleted, enabled, next_run_at),
  KEY idx_sched_saved (saved_id),
  KEY idx_sched_owner (deleted, owner),
  KEY idx_sched_node (deleted, node_code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='R5定时检索任务';

CREATE TABLE IF NOT EXISTS scheduled_search_run (
  id           BIGINT       NOT NULL COMMENT '主键',
  scheduled_id BIGINT       NOT NULL COMMENT '定时检索任务ID',
  saved_id     BIGINT       NOT NULL COMMENT '保存的检索ID',
  started_at   DATETIME     NOT NULL COMMENT '开始时间',
  finished_at  DATETIME     COMMENT '结束时间',
  hit_count    INT          NOT NULL DEFAULT 0 COMMENT '命中数',
  status       VARCHAR(16)  NOT NULL COMMENT 'SUCCESS/FAILED',
  error_msg    VARCHAR(1000) COMMENT '失败原因（不静默）',
  alert_id     BIGINT       COMMENT '生成的告警ID（同日去重）',
  alert_date   DATE         NULL COMMENT '告警去重日期（唯一键保证同任务同日最多一条告警）',
  PRIMARY KEY (id),
  KEY idx_sched_run_task (scheduled_id, started_at),
  KEY idx_sched_run_alert (scheduled_id, alert_id, started_at),
  UNIQUE KEY uk_sched_alert_day (scheduled_id, alert_date)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='R5定时检索执行留痕';

-- ============ R5/G8 审批 SLA 提醒与升级留痕（幂等追加） ============
CREATE TABLE IF NOT EXISTS soar_approval_sla (
  id           BIGINT       NOT NULL COMMENT '主键',
  approval_id  BIGINT       NOT NULL COMMENT 'soar_approval.id',
  reminded_at  DATETIME     COMMENT '到期前提醒时间（只提醒一次）',
  escalated_at DATETIME     COMMENT '超时升级时间（只升级一次）',
  escalated_to VARCHAR(500) COMMENT '升级接收人（逗号分隔）',
  status       VARCHAR(16)  NOT NULL DEFAULT 'PENDING' COMMENT 'PENDING/REMINDED/ESCALATED',
  create_time  DATETIME     DEFAULT CURRENT_TIMESTAMP,
  update_time  DATETIME     DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  deleted      BIGINT       NOT NULL DEFAULT 0 COMMENT '逻辑删除(0存活)',
  PRIMARY KEY (id),
  UNIQUE KEY uk_sla_approval (approval_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='R5审批SLA提醒与升级留痕';

-- ============ 2026-12-23 整改幂等升级：对象级授权快照 / 定时任务租约 / 告警同日去重 / 情报鉴权头扩容 ============
DROP PROCEDURE IF EXISTS upgrade_20261223_remediation;
DELIMITER $$
CREATE PROCEDURE upgrade_20261223_remediation()
BEGIN
  IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS
                 WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='saved_search' AND COLUMN_NAME='creator_scope') THEN
    ALTER TABLE saved_search ADD COLUMN creator_scope VARCHAR(16) COMMENT '创建者数据范围快照 ALL/NODE/SELF' AFTER created_by;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS
                 WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='saved_search' AND COLUMN_NAME='node_code') THEN
    ALTER TABLE saved_search ADD COLUMN node_code VARCHAR(64) COMMENT '创建者节点编码快照' AFTER creator_scope;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM information_schema.STATISTICS
                 WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='saved_search' AND INDEX_NAME='idx_saved_owner') THEN
    ALTER TABLE saved_search ADD INDEX idx_saved_owner (deleted, created_by);
  END IF;
  IF NOT EXISTS (SELECT 1 FROM information_schema.STATISTICS
                 WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='saved_search' AND INDEX_NAME='idx_saved_node') THEN
    ALTER TABLE saved_search ADD INDEX idx_saved_node (deleted, node_code);
  END IF;

  IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS
                 WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='scheduled_search' AND COLUMN_NAME='creator_scope') THEN
    ALTER TABLE scheduled_search ADD COLUMN creator_scope VARCHAR(16) COMMENT '创建者数据范围快照 ALL/NODE/SELF' AFTER owner;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS
                 WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='scheduled_search' AND COLUMN_NAME='node_code') THEN
    ALTER TABLE scheduled_search ADD COLUMN node_code VARCHAR(64) COMMENT '创建者节点编码快照' AFTER creator_scope;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS
                 WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='scheduled_search' AND COLUMN_NAME='lease_until') THEN
    ALTER TABLE scheduled_search ADD COLUMN lease_until DATETIME NULL COMMENT '执行租约截止时间' AFTER last_run_at;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS
                 WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='scheduled_search' AND COLUMN_NAME='claim_token') THEN
    ALTER TABLE scheduled_search ADD COLUMN claim_token VARCHAR(64) NULL COMMENT '本次抢占令牌' AFTER lease_until;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS
                 WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='scheduled_search' AND COLUMN_NAME='version') THEN
    ALTER TABLE scheduled_search ADD COLUMN version INT NOT NULL DEFAULT 0 COMMENT '乐观版本号' AFTER claim_token;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM information_schema.STATISTICS
                 WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='scheduled_search' AND INDEX_NAME='idx_sched_owner') THEN
    ALTER TABLE scheduled_search ADD INDEX idx_sched_owner (deleted, owner);
  END IF;
  IF NOT EXISTS (SELECT 1 FROM information_schema.STATISTICS
                 WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='scheduled_search' AND INDEX_NAME='idx_sched_node') THEN
    ALTER TABLE scheduled_search ADD INDEX idx_sched_node (deleted, node_code);
  END IF;

  IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS
                 WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='scheduled_search_run' AND COLUMN_NAME='alert_date') THEN
    ALTER TABLE scheduled_search_run ADD COLUMN alert_date DATE NULL COMMENT '告警去重日期' AFTER alert_id;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM information_schema.STATISTICS
                 WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='scheduled_search_run' AND INDEX_NAME='uk_sched_alert_day') THEN
    ALTER TABLE scheduled_search_run ADD UNIQUE KEY uk_sched_alert_day (scheduled_id, alert_date);
  END IF;

  IF EXISTS (SELECT 1 FROM information_schema.COLUMNS
             WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='threat_feed' AND COLUMN_NAME='auth_header'
               AND CHARACTER_MAXIMUM_LENGTH < 1024) THEN
    ALTER TABLE threat_feed MODIFY COLUMN auth_header VARCHAR(1024) COMMENT '鉴权头(AES-256-GCM密文存储,仅填key的源使用)';
  END IF;
END$$
DELIMITER ;
CALL upgrade_20261223_remediation();
DROP PROCEDURE IF EXISTS upgrade_20261223_remediation;
