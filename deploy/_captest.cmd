CID=manual-test-$(date +%s)
RP=$(grep REDIS_PASSWORD /opt/log-audit/backend/audit.env | cut -d= -f2)
echo "cid=$CID"
/usr/local/redis/bin/redis-cli -a "$RP" --no-auth-warning SET "audit:captcha:$CID" "testdigest" EX 300
/usr/local/redis/bin/redis-cli -a "$RP" --no-auth-warning GET "audit:captcha:$CID"
/usr/local/redis/bin/redis-cli -a "$RP" --no-auth-warning KEYS 'audit:captcha:*' | head -5
