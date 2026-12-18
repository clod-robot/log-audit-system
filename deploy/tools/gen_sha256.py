# -*- coding: utf-8 -*-
"""生成后端 jar + 前端 dist 的 SHA-256 清单（构建流水线制品校验用）。

用法：python deploy/tools/gen_sha256.py [-o artifacts.sha256]
"""
import hashlib
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
JAR_GLOB_DIR = os.path.join(ROOT, 'backend', 'target')
DIST = os.path.join(ROOT, 'frontend', 'dist')


def sha256(path, chunk=1 << 20):
    h = hashlib.sha256()
    with open(path, 'rb') as fh:
        while True:
            b = fh.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def main():
    out = sys.argv[sys.argv.index('-o') + 1] if '-o' in sys.argv else os.path.join(ROOT, 'artifacts.sha256')
    files = []
    if os.path.isdir(JAR_GLOB_DIR):
        for f in sorted(os.listdir(JAR_GLOB_DIR)):
            if f.endswith('.jar'):
                files.append(os.path.join(JAR_GLOB_DIR, f))
    for base, _, names in os.walk(DIST):
        for n in sorted(names):
            files.append(os.path.join(base, n))

    if not files:
        print('[FAIL] 未找到制品（backend/target/*.jar 或 frontend/dist）')
        return 1

    lines = []
    for f in files:
        lines.append(f'{sha256(f)}  {os.path.relpath(f, ROOT).replace(os.sep, "/")}')
    with open(out, 'w', encoding='utf-8', newline='\n') as fh:
        fh.write('\n'.join(lines) + '\n')

    jars = [f for f in files if f.endswith('.jar')]
    print(f'制品文件数: {len(files)}（jar {len(jars)} 个，dist {len(files) - len(jars)} 个）')
    for j in jars:
        print(f'JAR: {os.path.basename(j)} {os.path.getsize(j)} bytes')
    print(f'清单: {out}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
