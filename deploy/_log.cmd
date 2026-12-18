sudo journalctl -u log-audit --since "8 minutes ago" --no-pager | grep -aE "ERROR|Exception|settings" | tail -15
