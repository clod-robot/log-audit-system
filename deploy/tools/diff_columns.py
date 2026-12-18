# -*- coding: utf-8 -*-
"""对比 schema.sql 与线上库列定义，列出缺失列。"""
import re, subprocess, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import subprocess

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCHEMA = os.path.join(ROOT, 'infra', 'mysql', 'init', 'schema.sql')

def parse_schema():
    sql = open(SCHEMA, encoding='utf-8').read()
    tables = {}
    for name, body in re.findall(r'CREATE TABLE IF NOT EXISTS (\w+) \((.*?)\)\s*ENGINE', sql, re.S):
        cols = set()
        for line in body.split('\n'):
            line = line.strip().rstrip(',')
            m = re.match(r'`?(\w+)`?\s+(BIGINT|INT|TINYINT|VARCHAR|TEXT|DATETIME|TIMESTAMP|DECIMAL)', line, re.I)
            if m and m.group(1).upper() not in ('PRIMARY', 'KEY', 'UNIQUE', 'INDEX', 'CONSTRAINT'):
                cols.add(m.group(1))
        tables[name] = cols
    for m in re.finditer(r'ALTER\s+TABLE\s+`?(\w+)`?\s+ADD\s+COLUMN\s+`?(\w+)`?', sql, re.I):
        tables.setdefault(m.group(1), set()).add(m.group(2))
    return tables

def live_columns():
    cmd = ("sudo docker exec -e MYSQL_PWD=$(sudo grep '^MYSQL_PASSWORD=' /opt/log-audit/backend/audit.env | cut -d= -f2-) "
           "audit-mysql mysql -u$(sudo grep '^MYSQL_USER=' /opt/log-audit/backend/audit.env | cut -d= -f2-) "
           "log_audit -N -e \"SELECT TABLE_NAME,GROUP_CONCAT(COLUMN_NAME) FROM information_schema.COLUMNS "
           "WHERE TABLE_SCHEMA='log_audit' GROUP BY TABLE_NAME;\" 2>&1")
    proc = subprocess.run([sys.executable, 'ssh_helper.py', 'exec', '--cmd', cmd],
                          cwd=os.path.join(ROOT, 'deploy'), capture_output=True, text=True, timeout=180)
    text = proc.stdout + proc.stderr
    res = {}
    for line in text.splitlines():
        parts = line.split('\t')
        if len(parts) == 2 and re.fullmatch(r'\w+', parts[0]):
            res[parts[0]] = set(parts[1].split(','))
    return res

def main():
    schema = parse_schema()
    live = live_columns()
    missing = []
    for t, cols in schema.items():
        if t not in live:
            missing.append((t, '(整表缺失)'))
            continue
        diff = cols - live[t]
        if diff:
            missing.append((t, ','.join(sorted(diff))))
    if not missing:
        print('列定义一致：无缺失列')
        return 0
    print('缺失列：')
    for t, cols in missing:
        print(f'  {t}: {cols}')
    return 2

if __name__ == '__main__':
    raise SystemExit(main())
