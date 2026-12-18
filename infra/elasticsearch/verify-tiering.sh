#!/bin/bash
# ================================================================
# 验证热/冷数据是否真的落在对应物理介质节点上
# 用法: bash verify-tiering.sh [ES地址，默认 localhost:9200]
# ================================================================
ES=${1:-http://localhost:9200}

echo "========== 1. 节点角色与磁盘属性 =========="
echo "预期：es-hot 角色含 data_hot 且 attr.disk=ssd；es-warm/es-cold 为 hdd"
curl -s "$ES/_cat/nodes?v&h=name,node.roles,attr.disk,heap.percent,disk.used_percent"

echo ""
echo "========== 2. 各索引分片实际所在节点 =========="
echo "预期：hot 阶段分片在 es-hot；warm 阶段在 es-warm；cold 阶段在 es-cold"
curl -s "$ES/_cat/shards/audit-log-*?v&h=index,shard,prirep,state,node" || echo "（暂无 audit-log-* 索引，先写入几条日志）"

echo ""
echo "========== 3. 索引的分配约束 =========="
echo "预期：include._tier=data_hot 且 require.disk=ssd（新索引初始只在 SSD）"
curl -s "$ES/audit-log-*/_settings?filter_path=*.settings.index.routing.allocation" | head -c 2000

echo ""
echo ""
echo "========== 4. ILM 阶段与索引年龄 =========="
curl -s "$ES/audit-log-*/_ilm/explain?pretty" | head -c 2000

echo ""
echo "========== 5. 集群健康度（不能有 UNASSIGNED 分片） =========="
curl -s "$ES/_cluster/health?pretty" | grep -E 'status|unassigned_shards|active_shards'

echo ""
echo "========== 自动判定 =========="
HOT_SHARDS=$(curl -s "$ES/_cat/shards/audit-log-*?h=node" 2>/dev/null | sort -u)
if echo "$HOT_SHARDS" | grep -q "es-warm\|es-cold"; then
  echo "注意：发现分片位于 es-warm/es-cold，说明这些索引已进入温/冷阶段（正常）或更早索引未清理。"
fi
if curl -s "$ES/_cluster/health" | grep -q '"unassigned_shards":[1-9]'; then
  echo "异常：存在 UNASSIGNED 分片！常见原因：ILM 的 _tier 值与节点 node.roles 不匹配，或 require.disk 属性缺失。"
else
  echo "正常：无未分配分片，分层策略与节点角色匹配。"
fi
echo ""
echo "========== 物理介质核对（在宿主机执行） =========="
echo "SSD 节点数据目录：\${SSD_ROOT}/elasticsearch/hot  → 应位于固态盘（lsblk -d -o NAME,ROTA，ROTA=0）"
echo "HDD 节点数据目录：\${HDD_ROOT}/elasticsearch/{warm,cold} → 应位于机械盘（ROTA=1）"
