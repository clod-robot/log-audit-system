
set +e
JAR=/opt/log-audit/backend/log-audit-system-1.0.0.jar
NGINX_CONF=/home/mzp/nginx-1.24.0/conf/conf.d/audit.conf
TEMP_DIR=/opt/log-audit/backend/.bluegreen-8081
TEMP_LOG=/opt/log-audit/backend/.bluegreen-8081.log

rollback() {
  echo "[rollback] 恢复 nginx 指向 :8080"
  sudo sed -i 's#proxy_pass         http://127.0.0.1:8081;#proxy_pass         http://127.0.0.1:8080;#' /home/mzp/nginx-1.24.0/conf/conf.d/audit.conf
  sudo /usr/local/nginx/sbin/nginx -t && sudo /usr/local/nginx/sbin/nginx -s reload
  echo "[rollback] 确保主服务 :8080 运行"
  sudo systemctl is-active --quiet log-audit || sudo systemctl start log-audit
  echo "[rollback] 清理临时实例"
  if [ -f "$TEMP_DIR/pid" ]; then sudo kill $(cat "$TEMP_DIR/pid") 2>/dev/null; fi
}

echo "=== [1/7] 原子替换正式 jar（备份旧版）==="
sudo cp -a "$JAR" "$JAR.bak-bluegreen" || { echo "[FAIL] 备份失败"; exit 1; }
sudo mv "$JAR.new" "$JAR" || { echo "[FAIL] 替换失败"; rollback; exit 1; }
echo "[OK] 新 jar 就位 $(stat -c %s "$JAR") bytes"

echo "=== [2/7] 起临时实例 :8081（采集禁用）==="
sudo rm -rf "$TEMP_DIR"; sudo mkdir -p "$TEMP_DIR"
# audit.env 中 JAVA_OPTS 未加引号（含空格），source 会被 shell 误拆报错；
# 先过滤掉该行生成干净 env 文件，再显式 export 完整 JAVA_OPTS 字面值。
# 注意：TEMP_DIR 为 root 所有，重定向必须在 sudo 内执行，否则非 root shell 无写权限。
sudo bash -c "grep -v '^JAVA_OPTS=' /opt/log-audit/backend/audit.env > /opt/log-audit/backend/.bluegreen-8081/env.clean"
sudo bash -c '
  set -a
  . /opt/log-audit/backend/.bluegreen-8081/env.clean
  set +a
  export JAVA_OPTS="-Xms1g -Xmx2g -XX:+UseG1GC -Dfile.encoding=UTF-8 -Duser.timezone=Asia/Shanghai"
  export SERVER_PORT=8081
  export SYSLOG_ENABLED=false
  export SYSLOG_TLS_ENABLED=false
  nohup java $JAVA_OPTS -jar /opt/log-audit/backend/log-audit-system-1.0.0.jar > /opt/log-audit/backend/.bluegreen-8081.log 2>&1 &
  echo $! > /opt/log-audit/backend/.bluegreen-8081/pid
'
TEMP_PID=$(sudo cat "$TEMP_DIR/pid")
echo "[OK] 临时实例 PID=$TEMP_PID"

echo "=== [3/7] 等临时实例就绪 /api/health/ready ==="
TEMP_READY=0
for i in $(seq 1 45); do
  sleep 1
  CODE=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8081/api/health/ready 2>/dev/null)
  if [ "$CODE" = "200" ]; then TEMP_READY=1; break; fi
  if ! sudo kill -0 "$TEMP_PID" 2>/dev/null; then
    echo "[FAIL] 临时实例进程退出"; sudo tail -30 /opt/log-audit/backend/.bluegreen-8081.log; break
  fi
done
if [ "$TEMP_READY" != "1" ]; then
  echo "[FAIL] 临时实例未就绪"; sudo tail -30 /opt/log-audit/backend/.bluegreen-8081.log; rollback; exit 1
fi
echo "[OK] 临时实例 ready"

echo "=== [4/7] nginx 切流到 :8081（Web/API 无损）==="
sudo sed -i 's#proxy_pass         http://127.0.0.1:8080;#proxy_pass         http://127.0.0.1:8081;#' /home/mzp/nginx-1.24.0/conf/conf.d/audit.conf
sudo /usr/local/nginx/sbin/nginx -t && sudo /usr/local/nginx/sbin/nginx -s reload
if [ $? -ne 0 ]; then echo "[FAIL] nginx 切流失败"; rollback; exit 1; fi
echo "[OK] 流量已切到新版本 :8081"

echo "=== [5/7] 停旧 :8080 → 用新 jar 重启（采集恢复）==="
sudo systemctl stop log-audit
sleep 2
sudo systemctl start log-audit
echo "[OK] 主服务重启中"

echo "=== [6/7] 等 :8080 ready → nginx 切回 ==="
MAIN_READY=0
for i in $(seq 1 45); do
  sleep 1
  CODE=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/api/health/ready 2>/dev/null)
  if [ "$CODE" = "200" ]; then MAIN_READY=1; break; fi
done
if [ "$MAIN_READY" != "1" ]; then
  echo "[FAIL] 主服务未就绪"; sudo journalctl -u log-audit --since '60 seconds ago' --no-pager | grep -E 'ERROR|Exception|Caused by' | tail -10
  rollback; exit 1
fi
sudo sed -i 's#proxy_pass         http://127.0.0.1:8081;#proxy_pass         http://127.0.0.1:8080;#' /home/mzp/nginx-1.24.0/conf/conf.d/audit.conf
sudo /usr/local/nginx/sbin/nginx -t && sudo /usr/local/nginx/sbin/nginx -s reload
echo "[OK] 流量已切回 :8080（新版本 + 采集）"

echo "=== [7/7] 停临时实例 :8081 ==="
sudo kill "$TEMP_PID" 2>/dev/null
sudo rm -rf "$TEMP_DIR"

echo "=== 最终状态 ==="
echo "SERVICE=$(sudo systemctl is-active log-audit)"
echo "HEALTH=$(curl -s http://127.0.0.1:8080/api/health/ready)"
echo "NGINX_PROXY=$(grep -o '127.0.0.1:80[0-9][0-9]' /home/mzp/nginx-1.24.0/conf/conf.d/audit.conf | head -1)"
echo "JAR_MD5=$(md5sum "$JAR" | cut -d' ' -f1)"
sudo journalctl -u log-audit --since '90 seconds ago' --no-pager 2>/dev/null | grep -E 'Started LogAuditApplication|ERROR|Exception' | tail -6
echo "BLUEGREEN_DONE=1"
