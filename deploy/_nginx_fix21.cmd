python3 <<'PY'
import re
conf = '/usr/local/nginx/conf/nginx.conf'
s = open(conf).read()
# 注释原 listen 80 默认 server 块（保持 8090 server 不动）
old = s[s.index('    server {'):s.index('# Log Audit System')]
commented = ''.join('    #' + line.lstrip() + '\n' if line.strip() else '\n' for line in old.rstrip().splitlines())
s = s.replace(old, commented + '\n')
open(conf, 'w').write(s)
print('80 default server commented out')
PY
# 停掉游离的手动 master（无 systemd 管理）
pkill -f 'nginx: master process /usr/local/nginx/sbin/nginx$' 2>/dev/null
sleep 1
systemctl restart nginx
sleep 2
systemctl is-active nginx
echo '=== 监听验证 ==='
ss -tlnp | grep -E ':(80|9000|8090) ' | awk '{print $4, $6}'
echo '=== 页面与代理 ==='
curl -s -m 5 -o /dev/null -w 'page=%{http_code}\n' http://127.0.0.1:8090/login
curl -s -m 5 -o /dev/null -w 'api=%{http_code}\n' http://127.0.0.1:8090/api/auth/captcha
echo '=== 企业平台 80/9000 不受影响 ==='
curl -s -m 5 -o /dev/null -w 'port80=%{http_code}\n' http://127.0.0.1/
curl -s -m 5 -o /dev/null -w 'port9000=%{http_code}\n' http://127.0.0.1:9000/
