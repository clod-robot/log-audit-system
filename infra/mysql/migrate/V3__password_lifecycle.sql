-- ============================================================
-- V3 增量迁移：密码生命周期（等保三级「身份鉴别」定期更换 + 防复用）
-- 适用：已部署环境（幂等，可重复执行，无需清库）
-- 执行：mysql -uroot -p<PASS> log_audit < infra/mysql/migrate/V3__password_lifecycle.sql
-- ============================================================

DROP PROCEDURE IF EXISTS pwd_lifecycle_upgrade;
DELIMITER $$
CREATE PROCEDURE pwd_lifecycle_upgrade()
BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS
                   WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'sys_user'
                     AND COLUMN_NAME = 'password_update_time') THEN
        ALTER TABLE sys_user ADD COLUMN password_update_time DATETIME
            COMMENT '最近一次设置/修改密码时间(用于定期更换判定)' AFTER mfa_recovery_hash;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.COLUMNS
                   WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'sys_user'
                     AND COLUMN_NAME = 'password_must_change') THEN
        ALTER TABLE sys_user ADD COLUMN password_must_change TINYINT DEFAULT 0
            COMMENT '下次登录必须修改密码 1是0否' AFTER password_update_time;
    END IF;
END$$
DELIMITER ;
CALL pwd_lifecycle_upgrade();
DROP PROCEDURE IF EXISTS pwd_lifecycle_upgrade;

-- 存量账号：把密码更新时间回填为当前时间，避免升级后立即因「密码过期」全员被强制改密；
-- 之后按密码策略的 expireDays（默认 90 天）滚动过期。
UPDATE sys_user SET password_update_time = NOW() WHERE password_update_time IS NULL;

CREATE TABLE IF NOT EXISTS sys_user_password_history (
  id            BIGINT       NOT NULL COMMENT '主键',
  user_id       BIGINT       NOT NULL COMMENT '用户ID',
  password_hash VARCHAR(200) NOT NULL COMMENT '历史密码哈希(BCrypt)',
  create_time   DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_pwd_hist_user (user_id, create_time)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='用户历史密码哈希表';
