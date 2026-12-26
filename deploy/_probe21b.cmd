echo '=== Java 进程 ==='
ps -ef | grep '[j]ava' | awk '{print $1, $2, $NF}' | head -8
echo '=== 20773/3310 端口归属 ==='
ss -tlnp 2>/dev/null | grep -E ':20773|:3310'
echo '=== MySQL root 登录测试 ==='
mysql -uroot -p"${MYSQL_ROOT_PASSWORD:?missing MYSQL_ROOT_PASSWORD}" -e "SELECT VERSION(); SHOW DATABASES;" 2>&1 | grep -v "Using a password" | head -12
echo '=== Redis 密码测试 ==='
redis-cli -h 127.0.0.1 ping 2>&1; REDISCLI_AUTH="${REDIS_PASSWORD:?missing REDIS_PASSWORD}" redis-cli -h 127.0.0.1 ping 2>&1 | tail -1
echo '=== 网络出口 ==='
timeout 6 curl -sI https://mirrors.aliyun.com 2>&1 | head -1 || echo NO_INTERNET
echo '=== Nginx 配置 ==='
/usr/local/nginx/sbin/nginx -V 2>&1 | head -2; ls /usr/local/nginx/conf/ 2>/dev/null | head; grep -rE 'server_name|listen|root ' /usr/local/nginx/conf/nginx.conf 2>/dev/null | head -10
echo '=== 企业平台部署目录 ==='
ls /opt 2>/dev/null; ls /home/mao 2>/dev/null | head -10
echo '=== 磁盘分区大目录 ==='
ls /data 2>/dev/null | head -8
