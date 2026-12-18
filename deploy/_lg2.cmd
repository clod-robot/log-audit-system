sudo journalctl -u log-audit --since "12 minutes ago" --no-pager | grep -aE "恶意锁定|失败次数超限|登录失败" | tail -20
