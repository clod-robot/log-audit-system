-- ============================================================
-- V2 增量迁移：MFA 双因素认证（等保三级「身份鉴别」密码技术因子）
-- 适用：已部署的 100.3 / 100.21 环境（无需清库，幂等可重复执行）
-- 执行：mysql -uroot -p<PASS> audit < infra/mysql/migrate/V2__mfa.sql
-- ============================================================

-- MySQL 8.0 不支持 ADD COLUMN IF NOT EXISTS，用存储过程做幂等判断
DROP PROCEDURE IF EXISTS mfa_upgrade;
DELIMITER $$
CREATE PROCEDURE mfa_upgrade()
BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS
                   WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'sys_user'
                     AND COLUMN_NAME = 'mfa_enabled') THEN
        ALTER TABLE sys_user ADD COLUMN mfa_enabled TINYINT DEFAULT 0
            COMMENT 'MFA双因素认证开关 1启用0未启用(等保三级身份鉴别)' AFTER status;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS
                   WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'sys_user'
                     AND COLUMN_NAME = 'mfa_secret') THEN
        ALTER TABLE sys_user ADD COLUMN mfa_secret VARCHAR(128)
            COMMENT 'TOTP密钥(Base32),后端持有绝不下发前端' AFTER mfa_enabled;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS
                   WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'sys_user'
                     AND COLUMN_NAME = 'mfa_recovery_hash') THEN
        ALTER TABLE sys_user ADD COLUMN mfa_recovery_hash JSON
            COMMENT '一次性恢复码SHA-256摘要数组,用后即销' AFTER mfa_secret;
    END IF;
END$$
DELIMITER ;
CALL mfa_upgrade();
DROP PROCEDURE IF EXISTS mfa_upgrade;

-- 说明：新增字段默认 mfa_enabled=0，存量账号登录行为完全不变，
--       需各用户自行在「安全设置」中绑定验证器后才启用双因素，灰度无感。
