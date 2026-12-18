#!/usr/bin/env python3
"""生成纯 MyBatis 的实体 CRUD XML，并校验列名与 schema.sql 一致。

用法：
  python deploy/tools/gen_mybatis_xml.py --check    # 只校验，不写文件
  python deploy/tools/gen_mybatis_xml.py            # 生成 XML + 清理实体注解 + 改 Mapper 继承
"""
import argparse
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ENTITY_DIRS = [os.path.join(ROOT, "backend/src/main/java/com/audit/entity"),
               os.path.join(ROOT, "backend/src/main/java/com/audit/collector/entity")]
MAPPER_DIRS = [
    os.path.join(ROOT, "backend/src/main/java/com/audit/mapper"),
    os.path.join(ROOT, "backend/src/main/java/com/audit/collector/mapper"),
]
XML_DIR = os.path.join(ROOT, "backend/src/main/resources/mapper")
SCHEMA = os.path.join(ROOT, "infra/mysql/init/schema.sql")

SCALAR_TYPES = {"Long", "Integer", "String", "Boolean", "Double", "Float", "BigDecimal",
                "LocalDateTime", "LocalDate", "LocalTime", "Short", "Byte"}


def camel_to_snake(name: str) -> str:
    out = []
    for i, ch in enumerate(name):
        if ch.isupper() and i > 0 and (name[i - 1].islower() or name[i - 1].isdigit()):
            out.append("_")
        out.append(ch.lower())
    return "".join(out)


def parse_schema():
    """解析 schema.sql 得到 {table: set(columns)}"""
    tables = {}
    with open(SCHEMA, "r", encoding="utf-8", errors="replace") as fh:
        sql = fh.read()
    for m in re.finditer(r"CREATE TABLE(?:\s+IF NOT EXISTS)?\s+`?(\w+)`?\s*\((.*?)\n\)\s*ENGINE",
                         sql, re.S | re.I):
        table, body = m.group(1), m.group(2)
        cols = set()
        for line in body.splitlines():
            line = line.strip()
            if not line or line.startswith(("PRIMARY KEY", "KEY ", "UNIQUE KEY", "INDEX ", "CONSTRAINT")):
                continue
            cm = re.match(r"`?(\w+)`?\s+", line)
            if cm:
                cols.add(cm.group(1))
        tables[table] = cols
    # 动态 ALTER 补充的列（schema.sql 里用 PREPARE 幂等添加）
    for m in re.finditer(r"ALTER TABLE\s+`?(\w+)`?\s+ADD COLUMN\s+`?(\w+)`?", sql, re.I):
        tables.setdefault(m.group(1), set()).add(m.group(2))
    return tables


def parse_entity(path):
    with open(path, "r", encoding="utf-8") as fh:
        text = fh.read()
    cls = os.path.basename(path)[:-5]
    table = None
    m = re.search(r'@TableName\("([^"]+)"\)', text)
    if m:
        table = m.group(1)
    fields = []
    has_deleted = False
    has_create = False
    has_update = False
    # 记录 fill 注解作用于哪个字段
    for raw in text.splitlines():
        line = raw.strip()
        tm = re.match(r"private\s+([\w<>\[\], .]+?)\s+(\w+)\s*;", line)
        if not tm:
            continue
        ftype, fname = tm.group(1).strip(), tm.group(2)
        if ftype not in SCALAR_TYPES:
            continue
        fields.append({"name": fname, "type": ftype, "column": camel_to_snake(fname)})
    if re.search(r"@TableLogic", text):
        has_deleted = any(f["name"] == "deleted" for f in fields)
    has_create = any(f["name"] == "createTime" for f in fields)
    has_update = any(f["name"] == "updateTime" for f in fields)
    return {"cls": cls, "table": table or camel_to_snake(cls), "fields": fields,
            "hasDeleted": has_deleted, "hasCreate": has_create, "hasUpdate": has_update}


def gen_xml(e):
    ns = None
    for d in MAPPER_DIRS:
        p = os.path.join(d, e["cls"] + "Mapper.java")
        if os.path.isfile(p):
            pkg = "com.audit.collector.mapper" if "collector" in d else "com.audit.mapper"
            ns = pkg + "." + e["cls"] + "Mapper"
            break
    if ns is None:
        return None
    table = e["table"]
    fields = e["fields"]
    cols = [f for f in fields if f["name"] != "id"]
    idf = next(f for f in fields if f["name"] == "id")

    lines = []
    a = lines.append
    a('<?xml version="1.0" encoding="UTF-8"?>')
    a('<!DOCTYPE mapper PUBLIC "-//mybatis.org//DTD Mapper 3.0//EN" '
      '"http://mybatis.org/dtd/mybatis-3-mapper.dtd">')
    a(f'<mapper namespace="{ns}">')
    a('')
    a(f'  <resultMap id="BaseResultMap" type="{e["pkg"]}.{e["cls"]}">')
    a(f'    <id column="id" property="id"/>')
    for f in cols:
        a(f'    <result column="{f["column"]}" property="{f["name"]}"/>')
    a('  </resultMap>')
    a('')
    a('  <sql id="Base_Column_List">')
    a('    ' + ", ".join(f["column"] for f in fields))
    a('  </sql>')
    a('')
    # insert
    a(f'  <insert id="insert" parameterType="{e["pkg"]}.{e["cls"]}">')
    a(f'    INSERT INTO {table}')
    a('    <trim prefix="(" suffix=")" suffixOverrides=",">')
    for f in fields:
        a(f'      <if test="{f["name"]} != null">{f["column"]},</if>')
    a('    </trim>')
    a('    <trim prefix="VALUES (" suffix=")" suffixOverrides=",">')
    for f in fields:
        a(f'      <if test="{f["name"]} != null">#{{{f["name"]}}},</if>')
    a('    </trim>')
    a('  </insert>')
    a('')
    # updateById
    a(f'  <update id="updateById" parameterType="{e["pkg"]}.{e["cls"]}">')
    a(f'    UPDATE {table}')
    a('    <set>')
    for f in cols:
        a(f'      <if test="{f["name"]} != null">{f["column"]} = #{{{f["name"]}}},</if>')
    a('    </set>')
    a(f'    WHERE id = #{{id}}')
    a('  </update>')
    a('')
    # selectById
    a(f'  <select id="selectById" resultMap="BaseResultMap">')
    a(f'    SELECT <include refid="Base_Column_List"/> FROM {table} WHERE id = #{{id}}')
    if e["hasDeleted"]:
        a('    AND deleted = 0')
    a('  </select>')
    a('')
    # deleteById
    if e["hasDeleted"]:
        a(f'  <update id="deleteById">')
        a(f'    UPDATE {table} SET deleted = 1 WHERE id = #{{id}}')
        a('  </update>')
    else:
        a(f'  <delete id="deleteById">')
        a(f'    DELETE FROM {table} WHERE id = #{{id}}')
        a('  </delete>')
    a('')
    # selectBatchIds
    a(f'  <select id="selectBatchIds" resultMap="BaseResultMap">')
    a(f'    SELECT <include refid="Base_Column_List"/> FROM {table}')
    a('    WHERE id IN')
    a('    <foreach collection="list" item="item" open="(" separator="," close=")">#{item}</foreach>')
    if e["hasDeleted"]:
        a('    AND deleted = 0')
    a('  </select>')
    a('')
    a('</mapper>')
    return ns, "\n".join(lines) + "\n"


def clean_entity(path):
    with open(path, "r", encoding="utf-8") as fh:
        text = fh.read()
    out = []
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("import com.baomidou.mybatisplus"):
            continue
        if re.match(r"@(TableName|TableId|TableField|TableLogic)\b", s):
            continue
        if s.startswith("import lombok.Data;"):
            out.append(line)
            # 去掉多余空行风险：保持原样
            continue
        out.append(line)
    # 合并因删除注解产生的连续空行
    cleaned = re.sub(r"\n{3,}", "\n\n", "\n".join(out))
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(cleaned)


def clean_mapper(path):
    with open(path, "r", encoding="utf-8") as fh:
        text = fh.read()
    text = text.replace("import com.baomidou.mybatisplus.core.mapper.BaseMapper;",
                        "import com.audit.mybatis.BaseMapper;")
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="只校验列名，不写文件")
    args = ap.parse_args()

    schema = parse_schema()
    entities = []
    for d in ENTITY_DIRS:
        for name in sorted(os.listdir(d)):
            if name.endswith(".java"):
                e = parse_entity(os.path.join(d, name))
                e["pkg"] = ("com.audit.collector.entity"
                            if "collector" in d else "com.audit.entity")
                e["path"] = os.path.join(d, name)
                entities.append(e)

    problems = []
    for e in entities:
        cols = schema.get(e["table"])
        if cols is None:
            problems.append(f"表不存在: {e['table']} ({e['cls']})")
            continue
        for f in e["fields"]:
            if f["column"] not in cols:
                problems.append(f"{e['cls']}.{f['name']} -> {e['table']}.{f['column']} 列不存在")
    if problems:
        print("=== 列名校验问题 ===")
        for p in problems:
            print("  " + p)
    else:
        print(f"=== 列名校验通过：{len(entities)} 个实体全部匹配 schema.sql ===")

    if args.check:
        return 0 if not problems else 1

    os.makedirs(XML_DIR, exist_ok=True)
    written = 0
    for e in entities:
        res = gen_xml(e)
        if res is None:
            print(f"  [跳过] {e['cls']}: 未找到对应 Mapper 接口")
            continue
        ns, xml = res
        path = os.path.join(XML_DIR, e["cls"] + "Mapper.xml")
        if not os.path.isfile(path):
            with open(path, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(xml)
        written += 1
        clean_entity(e["path"])
        for d in MAPPER_DIRS:
            mp = os.path.join(d, e["cls"] + "Mapper.java")
            if os.path.isfile(mp):
                clean_mapper(mp)
    print(f"=== 已生成 {written} 份 CRUD XML，并清理实体注解 / Mapper 继承 ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
