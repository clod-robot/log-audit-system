# 后台持续发 syslog，每条带唯一 seq，供主进程切换期间采集不中断验证
cat > /tmp/bg_send.sh <<'SCRIPT'
#!/bin/bash
for i in $(seq 1 24); do
  printf '<134>Dec  3 10:40:00 e2echeck sshd[%d]: BGSEQ_%03d auth failure\n' "$i" "$i" | nc -u -w1 -s 192.168.100.3 192.168.100.3 514
  sleep 1.5
done
echo DONE > /tmp/bg_send.done
SCRIPT
chmod +x /tmp/bg_send.sh
rm -f /tmp/bg_send.done
nohup /tmp/bg_send.sh >/tmp/bg_send.log 2>&1 &
echo "bg sender started pid=$!"
