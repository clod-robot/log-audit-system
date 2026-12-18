echo '=== OS/MEM/DISK ==='
cat /etc/os-release | head -2; nproc; free -h | head -2; df -h / | tail -1
echo '=== JDK ==='
for d in /usr/lib/jvm/* /opt/jdk* /opt/java* /usr/local/java*; do [ -d "$d" ] && echo "$d"; done 2>/dev/null
which java && java -version 2>&1 | head -2
echo '=== 端口占用 ==='
ss -tlnp 2>/dev/null | awk '{print $4, $6}' | grep -E ':(80|443|8080|8081|8082|8090|3306|3307|6379|9092|514|601)$' 
echo '=== 全部监听端口 ==='
ss -tlnp 2>/dev/null | awk '{print $4}' | grep -oE '[0-9]+$' | sort -un | tr '\n' ' '; echo ''
echo '=== DOCKER ==='
docker --version 2>&1; systemctl is-active docker 2>&1; docker ps --format '{{.Names}} {{.Image}} {{.Ports}}' 2>/dev/null
echo '=== systemd 服务(自定义) ==='
systemctl list-units --type=service --state=running --no-pager 2>/dev/null | grep -vE 'systemd|dbus|ssh|cron|network|resolv|logind|getty|polkit|rsyslog|udev|timesync|accounting|ModemManager' | head -15
echo '=== nginx ==='
which nginx; ps -ef | grep '[n]ginx' | head -3
echo '=== MySQL/Redis 进程 ==='
ps -ef | grep -E '[m]ysqld|[r]edis' | head -5
echo '=== IP ==='
hostname -I
