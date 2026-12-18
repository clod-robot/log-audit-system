#!/usr/bin/env python3
"""校验 Mapper 接口方法 与 mapper.xml 语句 的一一对应关系。

检查项：
1) 每个接口方法（除 Object 方法与 static/default 方法）必须有同 id 的语句；
2) 同一 XML 内不得有重复 statement id；
3) 同一接口内不得有重复方法名；
4) XML namespace 必须对应真实存在的接口。
"""
import glob
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
JAVA_ROOTS = [os.path.join(ROOT, "backend/src/main/java")]
XML_DIR = os.path.join(ROOT, "backend/src/main/resources/mapper")

BASE_MAPPER_METHODS = {"insert", "updateById", "selectById", "deleteById", "selectBatchIds"}


def collect_interfaces():
    methods = {}
    dup = []
    for root in JAVA_ROOTS:
        for path in glob.glob(os.path.join(root, "**/*Mapper.java"), recursive=True):
            text = open(path, encoding="utf-8").read()
            pkg = re.search(r"package\s+([\w.]+);", text)
            cls = os.path.basename(path)[:-5]
            fqn = (pkg.group(1) + "." + cls) if pkg else cls
            body = text[text.find("interface"):]
            names = re.findall(r"\b([a-zA-Z_]\w*)\s*\([^;{)]*\)\s*;", body)
            seen, keep = set(), []
            for n in names:
                if n in keep:
                    dup.append(f"{fqn}#{n}")
                else:
                    keep.append(n)
            methods[fqn] = keep
    return methods, dup


def collect_statements():
    stmts = {}
    dup = []
    bad_ns = []
    for path in glob.glob(os.path.join(XML_DIR, "*.xml")):
        text = open(path, encoding="utf-8").read()
        # 去掉注释，避免注释里的示例语句被统计
        clean = re.sub(r"<!--.*?-->", "", text, flags=re.S)
        ns = re.search(r'<mapper\s+namespace="([^"]+)"', clean)
        if not ns:
            bad_ns.append(path)
            continue
        ids = re.findall(r'<(?:select|insert|update|delete)\s+[^>]*id="([^"]+)"', clean)
        seen = set()
        for i in ids:
            if i in seen:
                dup.append(f"{ns.group(1)}#{i}")
            seen.add(i)
        stmts.setdefault(ns.group(1), set()).update(seen)
    return stmts, dup, bad_ns


def main():
    methods, iface_dup = collect_interfaces()
    stmts, xml_dup, bad_ns = collect_statements()

    missing = []
    for fqn, names in methods.items():
        declared = stmts.get(fqn, set())
        for n in names:
            if n in BASE_MAPPER_METHODS:
                continue
            if n not in declared:
                missing.append(f"{fqn}#{n}")

    orphan_ns = [ns for ns in stmts if ns not in methods]

    print(f"接口数: {len(methods)}，XML namespace 数: {len(stmts)}")
    if iface_dup:
        print("\n[重复方法名]")
        for d in iface_dup:
            print("  " + d)
    if xml_dup:
        print("\n[重复 statement id]")
        for d in xml_dup:
            print("  " + d)
    if missing:
        print("\n[接口方法缺少 XML 语句]")
        for m in missing:
            print("  " + m)
    if bad_ns:
        print("\n[XML 缺少 namespace]")
        for b in bad_ns:
            print("  " + b)
    if orphan_ns:
        print("\n[XML namespace 无对应接口]")
        for o in orphan_ns:
            print("  " + o)

    ok = not (iface_dup or xml_dup or missing or bad_ns or orphan_ns)
    print("\n结果:", "全部一致" if ok else "存在问题")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
