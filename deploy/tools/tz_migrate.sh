#!/bin/bash
# 时区统一迁移：停服 -> 备份 -> datetime +8h -> 修 JVM TZ（随后由 deploy_jar 启动服务）
set -e
echo "=== 1. 停止服务 ==="
sudo systemctl stop log-audit
echo "service: $(systemctl is-active log-audit 2>/dev/null || echo stopped)"

echo "=== 2. 全库备份 ==="
sudo docker exec audit-mysql sh -c 'mysqldump -uroot -p"$MYSQL_ROOT_PASSWORD" --single-transaction --routines --triggers log_audit' > /home/mzp/log_audit_backup_pre_tz.sql 2>/dev/null
echo "backup bytes: $(stat -c %s /home/mzp/log_audit_backup_pre_tz.sql)"

echo "=== 3. 生成迁移 SQL ==="
sudo docker exec -i audit-mysql sh -c 'mysql -uroot -p"$MYSQL_ROOT_PASSWORD" -N' < /home/mzp/tz_generator.sql > /home/mzp/tz_migrate.sql 2>/dev/null
echo "update statements: $(grep -c '^UPDATE' /home/mzp/tz_migrate.sql)"

echo "=== 4. 执行迁移 ==="
sudo docker exec -i audit-mysql sh -c 'mysql -uroot -p"$MYSQL_ROOT_PASSWORD" log_audit' < /home/mzp/tz_migrate.sql 2>&1 | grep -v "Using a password" || true
echo "migrated"

echo "=== 5. 修正 JVM 时区 ==="
grep -q '^TZ=' /opt/log-audit/backend/audit.env || echo 'TZ=Asia/Shanghai' >> /opt/log-audit/backend/audit.env
grep -q 'user.timezone' /opt/log-audit/backend/audit.env || sed -i 's|^JAVA_OPTS=.*|JAVA_OPTS="$JAVA_OPTS -Duser.timezone=Asia/Shanghai"|' /opt/log-audit/backend/audit.env
grep -E '^TZ=|user.timezone' /opt/log-audit/backend/audit.env
echo "=== PREP_DONE ==="
