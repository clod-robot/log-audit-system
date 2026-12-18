#!/usr/bin/env python3
"""健壮地移除 Mapper 接口上的 SQL 注解（处理字符串内的嵌套括号）。"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TARGETS = [
    "backend/src/main/java/com/audit/mapper/AuditLogMapper.java",
    "backend/src/main/java/com/audit/mapper/AssetMapper.java",
    "backend/src/main/java/com/audit/mapper/AlertEventMapper.java",
    "backend/src/main/java/com/audit/mapper/SecurityRuleMapper.java",
    "backend/src/main/java/com/audit/analyze/situation/SituationMapper.java",
]
ANN = ("@Select", "@Update", "@Delete", "@Insert")


def strip(text: str) -> str:
    out = []
    i = 0
    n = len(text)
    while i < n:
        hit = None
        for a in ANN:
            if text.startswith(a, i):
                hit = a
                break
        if hit is None:
            out.append(text[i])
            i += 1
            continue
        # 跳到注解参数左括号
        j = i + len(hit)
        while j < n and text[j] in " \t":
            j += 1
        if j >= n or text[j] != "(":
            out.append(text[i])
            i += 1
            continue
        depth = 0
        in_str = False
        k = j
        while k < n:
            ch = text[k]
            if in_str:
                if ch == "\\":
                    k += 2
                    continue
                if ch == '"':
                    in_str = False
            else:
                if ch == '"':
                    in_str = True
                elif ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    if depth == 0:
                        k += 1
                        break
            k += 1
        i = k
        # 吞掉行尾空白与换行
        while i < n and text[i] in " \t\r":
            i += 1
        if i < n and text[i] == "\n":
            i += 1
    return "".join(out)


def main():
    for rel in TARGETS:
        path = os.path.join(ROOT, rel)
        with open(path, "r", encoding="utf-8") as fh:
            text = fh.read()
        before = sum(text.count(a + "(") for a in ANN)
        text = strip(text)
        text = re.sub(r"^import org\.apache\.ibatis\.annotations\.(Select|Update|Delete|Insert);\n", "", text, flags=re.M)
        text = re.sub(r"\n{3,}", "\n\n", text)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        after = sum(text.count(a + "(") for a in ANN)
        print(f"  {os.path.basename(path)}: {before} -> {after}")


if __name__ == "__main__":
    main()
