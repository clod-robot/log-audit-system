set -e
echo '=== [1/6] 原子替换 jar ==='
JAR=/opt/log-audit/backend/log-audit-system-1.0.0.jar
if [ -f "$JAR" ]; then cp "$JAR" "$JAR.bak-first"; fi
mv -f "$JAR.new" "$JAR"
ls -la "$JAR"
echo '=== [2/6] 提取凭据 ==='
RP=$(grep -E "^\s*requirepass\s+" /usr/local/redis/conf/redis.conf | grep -v "^#" | awk '{print $2}' | head -1)
JWT=$(openssl rand -hex 32)
ARCH=$(openssl rand -base64 30 | tr -dc 'a-zA-Z0-9' | head -c 32)
echo "redis-pw-length=${#RP} jwt-len=${#JWT} arch-len=${#ARCH}"
echo '=== [3/6] 生成 audit.env (web) ==='
cat > /opt/log-audit/backend/audit.env <<ENV
SPRING_PROFILES_ACTIVE=prod
SERVER_PORT=8080
MYSQL_HOST=127.0.0.1
MYSQL_PORT=3306
MYSQL_USER=audit
MYSQL_PASSWORD=${MYSQL_PASSWORD:?missing MYSQL_PASSWORD}
MYSQL_SSL=false
REDIS_HOST=127.0.0.1
REDIS_PORT=6379
REDIS_PASSWORD=$RP
KAFKA_SERVERS=127.0.0.1:9092
ES_HOSTS=127.0.0.1:9200
ES_USERNAME=
ES_PASSWORD=
CORS_ORIGINS=http://192.168.100.21:8090,http://localhost:8090,http://192.168.100.21,http://localhost:8080
TRUSTED_PROXIES=127.0.0.1,::1
AUDIT_JWT_SECRET=$JWT
AUDIT_ARCHIVE_KEY=$ARCH
SYSLOG_ENABLED=false
SYSLOG_BIND=0.0.0.0
SYSLOG_ALLOWED_SOURCES=192.168.100.0/24
JAVA_OPTS=-Xms1g -Xmx2g -XX:+UseG1GC -Dfile.encoding=UTF-8 -Duser.timezone=Asia/Shanghai
AUDIT_PDF_FONT=/opt/log-audit/fonts/simhei.ttf
TZ=Asia/Shanghai
AUDIT_ROLE=web
SYSLOG_TLS_ENABLED=false
ENV
chmod 600 /opt/log-audit/backend/audit.env
echo '=== [4/6] 生成 audit-collector.env ==='
cat > /opt/log-audit/backend/audit-collector.env <<ENV
SPRING_PROFILES_ACTIVE=prod
SERVER_PORT=8082
MYSQL_HOST=127.0.0.1
MYSQL_PORT=3306
MYSQL_USER=audit
MYSQL_PASSWORD=${MYSQL_PASSWORD:?missing MYSQL_PASSWORD}
MYSQL_SSL=false
REDIS_HOST=127.0.0.1
REDIS_PORT=6379
REDIS_PASSWORD=$RP
KAFKA_SERVERS=127.0.0.1:9092
ES_HOSTS=127.0.0.1:9200
ES_USERNAME=
ES_PASSWORD=
CORS_ORIGINS=http://192.168.100.21:8090
TRUSTED_PROXIES=127.0.0.1,::1
AUDIT_JWT_SECRET=$JWT
AUDIT_ARCHIVE_KEY=$ARCH
SYSLOG_ENABLED=true
SYSLOG_BIND=0.0.0.0
SYSLOG_ALLOWED_SOURCES=192.168.100.0/24
JAVA_OPTS=-Xms256m -Xmx768m -XX:+UseG1GC -Dfile.encoding=UTF-8 -Duser.timezone=Asia/Shanghai
AUDIT_PDF_FONT=/opt/log-audit/fonts/simhei.ttf
TZ=Asia/Shanghai
AUDIT_ROLE=collector
SYSLOG_TLS_ENABLED=true
ENV
chmod 600 /opt/log-audit/backend/audit-collector.env
echo '=== [5/6] systemd 双服务 ==='
cat > /etc/systemd/system/log-audit.service <<'UNIT'
[Unit]
Description=Log Audit System Backend - web role (Spring Boot)
After=network.target kafka.service mysql.service redis.service
Wants=kafka.service

[Service]
Type=simple
User=root
WorkingDirectory=/opt/log-audit/backend
EnvironmentFile=/opt/log-audit/backend/audit.env
ExecStart=/bin/bash -c 'exec java $JAVA_OPTS -jar /opt/log-audit/backend/log-audit-system-1.0.0.jar'
Restart=on-failure
RestartSec=10
StandardOutput=journal
StandardError=journal
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
UNIT
cat > /etc/systemd/system/log-audit-collector.service <<'UNIT'
[Unit]
Description=Log Audit Syslog Collector - collector role
After=network.target kafka.service mysql.service redis.service log-audit.service
Wants=kafka.service

[Service]
Type=simple
User=root
WorkingDirectory=/opt/log-audit/backend
EnvironmentFile=/opt/log-audit/backend/audit-collector.env
ExecStart=/bin/bash -c 'exec java $JAVA_OPTS -jar /opt/log-audit/backend/log-audit-system-1.0.0.jar'
Restart=on-failure
RestartSec=10
StandardOutput=journal
StandardError=journal
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
echo '=== [6/6] 完成（等待 Kafka 后启动）==='
