-- ============================================================
-- V4 增量迁移：OPT-C1 audit_log 索引精简（降低批量 INSERT 写放大）
-- 适用：已部署环境（幂等可重复执行）
-- 执行：mysql -uaudit -p log_audit < infra/mysql/migrate/V4__audit_log_index_slim.sql
--
-- 删除 3 个索引（13 -> 10）：
--   1) idx_node_code(node_code)        —— 被 idx_node_time(node_code, log_time) 最左前缀完全覆盖，纯冗余
--   2) idx_parse_status(parse_status)  —— 基数 3（PARSED/PARTIAL/UNRECOGNIZED），过滤仍走 idx_deleted_log_time
--   3) idx_threat_level(threat_level)  —— 基数 5，同上
-- 保留：PRIMARY / uk_event_id / idx_deleted_log_time / idx_user_time / idx_node_time /
--       idx_host_time / idx_source_ip / idx_dest_ip / idx_create_time / idx_event_category
--
-- 回滚（重建 3 个索引，按需执行）：
--   ALTER TABLE audit_log ADD INDEX idx_node_code (node_code),
--                         ADD INDEX idx_parse_status (parse_status),
--                         ADD INDEX idx_threat_level (threat_level);
-- ============================================================

DROP PROCEDURE IF EXISTS audit_log_index_slim;
DELIMITER $$
CREATE PROCEDURE audit_log_index_slim()
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.STATISTICS
               WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'audit_log'
                 AND INDEX_NAME = 'idx_node_code') THEN
        ALTER TABLE audit_log DROP INDEX idx_node_code;
    END IF;
    IF EXISTS (SELECT 1 FROM information_schema.STATISTICS
               WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'audit_log'
                 AND INDEX_NAME = 'idx_parse_status') THEN
        ALTER TABLE audit_log DROP INDEX idx_parse_status;
    END IF;
    IF EXISTS (SELECT 1 FROM information_schema.STATISTICS
               WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'audit_log'
                 AND INDEX_NAME = 'idx_threat_level') THEN
        ALTER TABLE audit_log DROP INDEX idx_threat_level;
    END IF;
END$$
DELIMITER ;
CALL audit_log_index_slim();
DROP PROCEDURE IF EXISTS audit_log_index_slim;
