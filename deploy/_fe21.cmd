echo '=== nginx.conf include 结构 ==='
grep -n "include" /usr/local/nginx/conf/nginx.conf | head -5
echo '=== 解压前端 ==='
rm -rf /usr/local/nginx/html/log-audit
mkdir -p /usr/local/nginx/html/log-audit
cd /usr/local/nginx/html/log-audit
unzip -oq /tmp/logaudit-dist.zip
ls | head -8
echo '=== 文件数 ==='
find . -type f | wc -l
