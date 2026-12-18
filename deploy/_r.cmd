sudo grep -iE "redis" /opt/log-audit/backend/audit.env | sed -E "s/(PASSWORD=).{2,}/\1***/" | head -5
