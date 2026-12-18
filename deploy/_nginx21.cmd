python3 <<'PY'
conf = '/usr/local/nginx/conf/nginx.conf'
orig = open(conf).read()
if 'log-audit' in orig:
    print('server block already present, skip')
else:
    import shutil
    shutil.copy(conf, conf + '.bak-logaudit')
    block = '''    # Log Audit System (8090)
    server {
        listen       8090;
        server_name  _;
        root   /usr/local/nginx/html/log-audit;
        index  index.html;
        gzip on;
        gzip_types text/css application/javascript application/json image/svg+xml;
        client_max_body_size 200m;
        location / { try_files $uri $uri/ /index.html; }
        location /api/ {
            proxy_pass http://127.0.0.1:8080;
            proxy_http_version 1.1;
            proxy_set_header Host $host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto $scheme;
            proxy_set_header Connection "";
            proxy_buffering off;
            proxy_read_timeout 3600s;
        }
    }
}
'''
    # 替换 http 块最后的 '}'（文件末尾）
    assert orig.rstrip().endswith('}')
    new = orig.rstrip()[:-1].rstrip() + '\n' + block
    open(conf, 'w').write(new)
    print('server block inserted')
PY
/usr/local/nginx/sbin/nginx -t 2>&1
/usr/local/nginx/sbin/nginx -s reload 2>&1
echo '=== 前端页面测试 ==='
curl -s -o /dev/null -w 'login-page=%{http_code}\n' http://127.0.0.1:8090/login
curl -s -o /dev/null -w 'root=%{http_code}\n' http://127.0.0.1:8090/
