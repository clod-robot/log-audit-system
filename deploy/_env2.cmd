sudo grep -E "MYSQL|DATASOURCE" /opt/log-audit/backend/audit.env | sed -E "s/(PASSWORD=).{2,}/\1***/" | head -10
