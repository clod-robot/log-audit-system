#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""仓库密钥/危险模式扫描（CI 阻断用）。

扫描 git 已跟踪文件中的硬编码凭据与不安全用法；命中时只输出
`文件:行号:类型`（绝不回显命中的值），并返回非 0。

用法:
    python deploy/secret_scan.py [--root <仓库根目录>]
"""
import argparse
import os
import re
import subprocess
import sys

SKIP_DIRS = {".git", "node_modules", "__pycache__", "dist", "target", "output"}
BINARY_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg", ".bmp",
    ".jar", ".war", ".zip", ".gz", ".tgz", ".tar", ".7z", ".rar",
    ".ttf", ".otf", ".woff", ".woff2", ".eot",
    ".class", ".so", ".dll", ".exe", ".bin", ".pdf", ".docx", ".xlsx", ".pptx",
    ".wasm", ".map", ".lock",
}
CODE_EXT = {
    ".py", ".sh", ".bash", ".cmd", ".bat", ".ps1", ".js", ".mjs", ".cjs",
    ".ts", ".tsx", ".jsx", ".vue", ".java", ".kt", ".groovy",
    ".xml", ".yml", ".yaml", ".properties", ".conf", ".ini", ".cfg",
    ".json", ".toml", ".txt",
}
SHELL_EXT = {".sh", ".bash", ".cmd", ".bat"}
DOC_EXT = {".md", ".rst"}
SCAN_NAMES = {"Jenkinsfile", "Dockerfile", "Makefile"}

# 明显占位符/测试用值：不视为真实凭据
TEST_PLACEHOLDERS = {
    "12345678", "abc12345", "wrong-password", "not-a-password",
    "test-token", "test_token", "test-token-123", "test-token-1234",
    "changeit", "changeme", "placeholder", "example", "dummy", "fake",
    "mock", "sample", "null", "none", "true", "false", "undefined",
}


def is_placeholder(value):
    v = value.strip().strip('"').strip("'")
    if not v:
        return True
    low = v.lower()
    if v.startswith("$") or v.startswith("%") or v.startswith("("):
        return True
    if v.startswith("<") and v.endswith(">"):
        return True
    if set(v) <= {"*"} or set(low) <= {"x"} or set(v) <= {"-"}:
        return True
    if low in TEST_PLACEHOLDERS:
        return True
    for kw in ("change_me", "changeme", "change-me", "placeholder", "example",
               "dummy", "fake", "mock", "sample", "your_", "your-",
               "wrong-password", "not-a-password", "test-token", "test_token",
               "test-secret", "test_secret", "os.environ", "getenv", "process.env",
               "$(", "`", "${", "%("):
        if kw in low:
            return True
    return False


# 1) 敏感键名赋值为引号字面量（password/passwd/pwd/secret/token/api_key）
RE_ASSIGN_QUOTED = re.compile(
    r"""(?i)\b(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|access[_-]?key)\b\s*[:=]\s*(['"])([^'"\n]{3,})\1"""
)
# 2) shell/config 中未加引号的敏感键赋值（排除 => / == 等语法）
RE_ASSIGN_BARE = re.compile(
    r"""(?i)^\s*(?:set\s+|export\s+)?[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY)\s*(?<![=<>!])=(?!=|>)\s*([^\s#;]+)"""
)
# 3) 命令行明文口令（-p 紧跟引号，或 --password 等长选项；避免误报 mkdir -p "x"）
RE_CLI_P = re.compile(r"""(?<![\w-])-p(['"])([^'"\n]+)\1""")
RE_CLI_LONG = re.compile(
    r"""(?i)--(?:password|passwd|token|api-key|secret)(?:=|\s+)(['"]?)([A-Za-z0-9_@#%+/.=-]{6,})\1(?=\s|$)"""
)
# 4) redis-cli 认证参数为字面量
RE_REDIS_A = re.compile(r"""(?<!\S)-a\s+(['"]?)([^\s'"]+)\1(?=\s|$)""")
# 5) 不信任主机密钥的自动策略
RE_AUTO_ADD = re.compile(r"AutoAdd" r"Policy")
# 6) shell eval
RE_EVAL = re.compile(r"""(?:^|[;&|]\s*|\s)eval\s+""")
# 7) echo 管道给 sudo -S 的明文口令
RE_ECHO_SUDO = re.compile(r"""echo\s+['"][^'"]+['"]\s*\|\s*sudo\s+-S""")
# 8) 高置信度密钥格式
RE_PRIVATE_KEY = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")
RE_PROVIDER_TOKEN = re.compile(r"\b(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|xox[baprs]-[A-Za-z0-9-]{10,})\b")


def tracked_files(root):
    try:
        out = subprocess.check_output(
            ["git", "-C", root, "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
            stderr=subprocess.DEVNULL,
        )
        seen, files = set(), []
        for p in out.decode("utf-8", "replace").split("\0"):
            if p and p not in seen:
                seen.add(p)
                files.append(p)
        if files:
            return files
    except Exception:  # noqa: BLE001
        pass
    # 非 git 环境兜底：遍历工作区
    files = []
    for base, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for n in names:
            files.append(os.path.relpath(os.path.join(base, n), root).replace(os.sep, "/"))
    return files


def should_scan(rel):
    parts = rel.split("/")
    if any(p in SKIP_DIRS for p in parts[:-1]):
        return None
    ext = os.path.splitext(rel)[1].lower()
    if ext in BINARY_EXT:
        return None
    name = os.path.basename(rel)
    if name in SCAN_NAMES:
        return "code"
    if ext in CODE_EXT:
        return "code"
    if ext in DOC_EXT:
        return "doc"
    return None


def scan_line(line, kind, rel, ext):
    hits = []

    def add(hit_type):
        hits.append(hit_type)

    # 高置信度格式：所有文本文件（含文档）都扫描
    if RE_PRIVATE_KEY.search(line):
        add("private-key")
    if RE_PROVIDER_TOKEN.search(line):
        add("provider-token")

    if kind == "doc":
        return hits

    for m in RE_ASSIGN_QUOTED.finditer(line):
        if not is_placeholder(m.group(2)):
            add("hardcoded-credential")
            break

    if ext not in {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".vue", ".java", ".kt"}:
        m = RE_ASSIGN_BARE.search(line)
        if m and not is_placeholder(m.group(1)):
            add("hardcoded-credential")

    if ext in SHELL_EXT or ext == ".py" or rel == "Jenkinsfile":
        for m in RE_CLI_P.finditer(line):
            if not is_placeholder(m.group(2)):
                add("cli-password")
                break
        for m in RE_CLI_LONG.finditer(line):
            if not is_placeholder(m.group(2)):
                add("cli-password")
                break
        if "redis-cli" in line:
            for m in RE_REDIS_A.finditer(line):
                if not is_placeholder(m.group(2)):
                    add("cli-password")
                    break

    if RE_AUTO_ADD.search(line):
        add("insecure-host-key-policy")
    if RE_ECHO_SUDO.search(line):
        add("sudo-password-literal")

    if ext in SHELL_EXT or rel == "Jenkinsfile":
        if RE_EVAL.search(line):
            add("shell-eval")

    return hits


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    args = ap.parse_args()
    root = os.path.abspath(args.root)

    files = tracked_files(root)
    findings = []
    scanned = 0
    for rel in files:
        kind = should_scan(rel)
        if not kind:
            continue
        path = os.path.join(root, rel.replace("/", os.sep))
        if not os.path.isfile(path):
            continue
        try:
            raw = open(path, "rb").read()
        except OSError:
            continue
        if b"\x00" in raw[:8192]:
            continue
        text = raw.decode("utf-8", "replace")
        ext = os.path.splitext(rel)[1].lower()
        scanned += 1
        for lineno, line in enumerate(text.splitlines(), 1):
            for hit in scan_line(line, kind, rel, ext):
                findings.append((rel, lineno, hit))

    for rel, lineno, hit in findings:
        print("%s:%d:%s" % (rel, lineno, hit))
    if findings:
        print("[secret-scan] FAILED: %d 处命中（已隐藏具体值），请改用环境变量或 deploy/.env"
              % len(findings), file=sys.stderr)
        return 1
    print("[secret-scan] OK: 0 命中（扫描 %d 个文件）" % scanned)
    return 0


if __name__ == "__main__":
    sys.exit(main())
