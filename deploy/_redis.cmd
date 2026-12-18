grep -E "requirepass" /usr/local/redis/conf/redis.conf | grep -v "^#" | head -2 | sed -E 's/(requirepass ).*/\1**(存在,见部署记录)**/'
RP=$(grep -E "^\s*requirepass\s+" /usr/local/redis/conf/redis.conf | grep -v "^#" | awk '{print $2}' | head -1)
/usr/local/redis/bin/redis-cli -a "$RP" ping 2>/dev/null | head -1
