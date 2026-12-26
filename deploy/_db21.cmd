echo '=== MySQL 建 log_audit 库与 audit 用户 ==='
mysql -uroot -p"${MYSQL_ROOT_PASSWORD:?missing MYSQL_ROOT_PASSWORD}" 2>&1 <<SQL
CREATE DATABASE IF NOT EXISTS log_audit DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS 'audit'@'%' IDENTIFIED BY '${MYSQL_PASSWORD:?missing MYSQL_PASSWORD}';
CREATE USER IF NOT EXISTS 'audit'@'localhost' IDENTIFIED BY '${MYSQL_PASSWORD:?missing MYSQL_PASSWORD}';
GRANT ALL PRIVILEGES ON log_audit.* TO 'audit'@'%';
GRANT ALL PRIVILEGES ON log_audit.* TO 'audit'@'localhost';
FLUSH PRIVILEGES;
SHOW DATABASES LIKE 'log_audit';
SQL
echo '=== audit 用户连接测试 ==='
mysql -uaudit -p"${MYSQL_PASSWORD:?missing MYSQL_PASSWORD}" -h127.0.0.1 log_audit -e "SELECT 1" 2>&1 | grep -v "Using a password"
echo '=== Redis 密码查找 ==='
grep -rE "^requirepass|^ *requirepass" /usr/local/redis/*.conf /etc/redis/*.conf /etc/redis.conf 2>/dev/null | head -3
find /usr/local/redis /etc -maxdepth 3 -name "redis*.conf" 2>/dev/null | head -5
echo '=== Redis ping 测试 ==='
RC=/usr/local/redis/bin/redis-cli
$RC ping 2>&1 | head -1
