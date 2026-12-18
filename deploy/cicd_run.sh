#!/usr/bin/env bash
# 本地可复现 CI/CD 流水线（无 git 仓库时用源码快照代替 checkout）
set -uo pipefail

ROOT="${CICD_ROOT:-/c/Users/Administrator/WorkBuddy/2026-11-21-18-34-02/log-audit-system}"
OUT_DIR="$ROOT/output/cicd"
STAMP=$(date +%Y%m%d-%H%M%S)
RUN_DIR="$OUT_DIR/$STAMP"
mkdir -p "$RUN_DIR"
LOG="$RUN_DIR/pipeline.log"
RESULTS="$RUN_DIR/results.tsv"
: > "$LOG"; : > "$RESULTS"

echo "CI/CD RUN $STAMP" | tee -a "$LOG"
echo "仓库: $ROOT（无 git，源码快照代替 checkout）" | tee -a "$LOG"

FAILED=0
run_stage() {
  local name="$1"; shift
  local start=$(date +%s)
  echo "" | tee -a "$LOG"
  echo "===== STAGE: $name =====" | tee -a "$LOG"
  if "$@" >> "$LOG" 2>&1; then
    local secs=$(( $(date +%s) - start ))
    printf "PASS\t%s\t%s\n" "$name" "$secs" >> "$RESULTS"
    echo "[PASS] $name (${secs}s)" | tee -a "$LOG"
  else
    local rc=$?
    local secs=$(( $(date +%s) - start ))
    printf "FAIL\t%s\t%s\n" "$name" "$secs" >> "$RESULTS"
    echo "[FAIL] $name (${secs}s, rc=$rc)" | tee -a "$LOG"
    FAILED=1
  fi
}

# ---------- 1. 源码快照 ----------
stage_snapshot() {
  local root_win=$(cygpath -m "$ROOT")
  local out_win=$(cygpath -m "$RUN_DIR/source-snapshot.zip")
  python - "$root_win" "$out_win" <<'PY'
import os, sys, zipfile
root, out = sys.argv[1], sys.argv[2]
skip = {'node_modules', 'target', 'dist', '.git', 'logs', 'output'}
with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED, compresslevel=6) as z:
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in skip]
        for f in files:
            p = os.path.join(base, f)
            z.write(p, os.path.relpath(p, root))
print('source snapshot:', out, os.path.getsize(out), 'bytes')
PY
}

# ---------- 2. 质量闸门 ----------
stage_quality() {
  cd "$ROOT" || return 1
  python deploy/tools/verify_mapper_bindings.py || return 1
  local hits=$(grep -rn "com.baomidou" backend/src backend/pom.xml 2>/dev/null | wc -l)
  echo "MyBatis-Plus 引用数: $hits"
  [ "$hits" -eq 0 ] || return 1
  python deploy/tools/diff_indexes.py || return 1
  python deploy/tools/diff_columns.py || return 1
}

# ---------- 3. 构建 ----------
stage_build_backend() {
  cd "$ROOT/backend" || return 1
  export JAVA_HOME="/c/Program Files/Java/jdk-21.0.12.1"
  export PATH="$JAVA_HOME/bin:$PATH"
  # Jenkins 以 SYSTEM 运行，~/.m2 为空；复用管理员已缓存的依赖
  export MAVEN_OPTS="-Dmaven.repo.local=C:/Users/Administrator/.m2/repository"
  /c/software/apache-maven-3.9.9/bin/mvn -q -s "C:/Users/Administrator/.m2/settings.xml" clean package -DskipTests
}
stage_build_frontend() {
  cd "$ROOT/frontend" || return 1
  export npm_config_cache="C:/Users/Administrator/AppData/Roaming/npm-cache"
  if [ -f package-lock.json ]; then npm ci --offline || npm ci; else npm install --offline || npm install; fi
  npm run build:prod
}

# ---------- 4. 制品校验 ----------
stage_artifacts() {
  cd "$ROOT" || return 1
  sha256sum backend/target/log-audit-system-1.0.0.jar > "$RUN_DIR/artifacts.sha256"
  find frontend/dist -type f -print0 | sort -z | xargs -0 sha256sum >> "$RUN_DIR/artifacts.sha256"
  echo -n "后端制品: " >> "$RUN_DIR/summary.txt"
  stat -c '%s bytes' backend/target/log-audit-system-1.0.0.jar >> "$RUN_DIR/summary.txt"
  echo -n "前端文件数: " >> "$RUN_DIR/summary.txt"
  find frontend/dist -type f | wc -l >> "$RUN_DIR/summary.txt"
  cat "$RUN_DIR/summary.txt"
}

# ---------- 5. 部署 ----------
stage_deploy_backend() {
  cd "$ROOT" || return 1
  python deploy/tools/deploy_jar.py
}
stage_deploy_frontend() {
  cd "$ROOT/deploy" || return 1
  local zip_path="$ROOT/frontend/dist-cicd-$STAMP.zip"
  local zip_win=$(cygpath -m "$zip_path")
  local dist_win=$(cygpath -m "$ROOT/frontend/dist")
  python - "$dist_win" "$zip_win" <<'ZIPPY'
import os, sys, zipfile
src, out = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED, compresslevel=6) as z:
    for base, _, files in os.walk(src):
        for f in files:
            p = os.path.join(base, f)
            z.write(p, os.path.relpath(p, src))
print('zip:', os.path.getsize(out), 'bytes')
ZIPPY
  python ssh_helper.py exec --cmd "sudo bash -c 'if [ -d /opt/log-audit/frontend/dist ]; then cp -r /opt/log-audit/frontend/dist /opt/log-audit/frontend/dist.bak-cicd-$STAMP; fi; rm -f /home/mzp/dist-cicd-$STAMP.zip; echo REMOTE_OK'" | grep -q REMOTE_OK || return 1
  echo "[info] 上传目标: /home/mzp/dist-cicd-$STAMP.zip"
  python ssh_helper.py putfile --local "../frontend/dist-cicd-$STAMP.zip" --remote "/home/mzp/dist-cicd-$STAMP.zip" || return 1
  python ssh_helper.py exec --cmd "sudo bash -c 'rm -rf /opt/log-audit/frontend/dist.new && mkdir -p /opt/log-audit/frontend/dist.new && unzip -q /home/mzp/dist-cicd-$STAMP.zip -d /opt/log-audit/frontend/dist.new && rm -rf /opt/log-audit/frontend/dist && mv /opt/log-audit/frontend/dist.new /opt/log-audit/frontend/dist && chown -R root:root /opt/log-audit/frontend/dist && rm -f /home/mzp/dist-cicd-$STAMP.zip && echo REMOTE_OK'" | grep -q REMOTE_OK || return 1
  rm -f "$zip_path"
}

# ---------- 6. 冒烟 / 回归 ----------
stage_smoke() {
  local code=$(curl -s -o /dev/null -w '%{http_code}' http://192.168.100.3:8090/api/auth/captcha)
  echo "GET /auth/captcha -> $code"
  [ "$code" = "200" ] || return 1
  local front=$(curl -s -o /dev/null -w '%{http_code}' http://192.168.100.3:8090/)
  echo "GET / -> $front"
  [ "$front" = "200" ] || return 1
}
stage_regression() { cd "$ROOT" && python deploy/tools/regress_all.py; }
stage_separation() { cd "$ROOT" && python deploy/tools/verify_separation.py; }
stage_menu_matrix() { cd "$ROOT" && python deploy/tools/verify_menu_matrix.py; }
stage_viewer_scope() { cd "$ROOT" && python deploy/tools/probe_viewer.py; }
stage_delete_token() { cd "$ROOT" && python deploy/tools/verify_delete_token.py; }
stage_ingest_e2e() { cd "$ROOT" && python deploy/tools/verify_scope_e2e.py; }

# ---------- 7. 清理 ----------
stage_cleanup() {
  cd "$ROOT/deploy" || return 1
  python ssh_helper.py exec --cmd-file _cleanup_e2e.sh
  python ssh_helper.py exec --cmd "sudo docker exec -e MYSQL_PWD=\$(sudo grep '^MYSQL_PASSWORD=' /opt/log-audit/backend/audit.env | cut -d= -f2-) audit-mysql mysql -u\$(sudo grep '^MYSQL_USER=' /opt/log-audit/backend/audit.env | cut -d= -f2-) log_audit -e \"DELETE FROM security_rule WHERE rule_code LIKE 'GOV-SD-LOOP%';\""
}

run_stage "01 源码快照" stage_snapshot
run_stage "02 质量闸门" stage_quality
run_stage "03 后端构建" stage_build_backend
run_stage "04 前端构建" stage_build_frontend
run_stage "05 制品校验" stage_artifacts
run_stage "06 后端部署" stage_deploy_backend
run_stage "07 前端部署" stage_deploy_frontend
run_stage "08 冒烟检查" stage_smoke
run_stage "09 全量接口回归" stage_regression
run_stage "10 三权分立矩阵" stage_separation
run_stage "11 菜单矩阵" stage_menu_matrix
run_stage "12 VIEWER 权限矩阵" stage_viewer_scope
run_stage "13 删除令牌闭环" stage_delete_token
run_stage "14 接入端到端" stage_ingest_e2e
run_stage "15 测试数据清理" stage_cleanup

# ---------- 报告 ----------
python - "$RUN_DIR" "$STAMP" "$FAILED" <<'PY'
import os, sys
run_dir, stamp, failed = sys.argv[1], sys.argv[2], int(sys.argv[3])
rows = []
for line in open(os.path.join(run_dir, 'results.tsv'), encoding='utf-8'):
    parts = line.rstrip('\n').split('\t')
    if len(parts) == 3:
        rows.append(parts)
passed = sum(1 for r in rows if r[0] == 'PASS')
art = os.path.join(run_dir, 'artifacts.sha256')
summary = open(os.path.join(run_dir, 'summary.txt'), encoding='utf-8').read() if os.path.exists(os.path.join(run_dir, 'summary.txt')) else '(未生成)'
lines = [
    f'# CI/CD 执行报告 — {stamp}', '',
    f'- 结果：**{"成功" if failed == 0 else "失败"}**（{passed}/{len(rows)} 阶段通过）',
    '- 目标环境：`http://192.168.100.3:8090`',
    '- 源码快照：`source-snapshot.zip`（无 git 仓库，以快照代替 checkout）', '',
    '## 阶段结果', '', '| 阶段 | 状态 | 耗时 |', '|---|---|---|'
]
for status, name, secs in rows:
    lines.append(f'| {name} | {"PASS" if status == "PASS" else "FAIL"} | {secs}s |')
lines += ['', '## 制品信息', '', '```', summary.rstrip(), '```', '',
          'SHA-256 清单见 `artifacts.sha256`；完整日志见 `pipeline.log`。']
p = os.path.join(run_dir, 'CI_CD_REPORT.md')
open(p, 'w', encoding='utf-8', newline='\n').write('\n'.join(lines) + '\n')
print('report:', p)
PY

echo ""
echo "CI/CD 完成: run_dir=$RUN_DIR failed=$FAILED"
exit $FAILED
