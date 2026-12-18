#!/bin/bash
# ================================================================
# Elasticsearch ILM 生命周期策略初始化（物理介质感知版）
#
# 前提：必须使用 docker-compose.tiered.yml 启动的 3 节点集群
#   es-hot  (data_hot,  SSD)  → 热层 0~1 天
#   es-warm (data_warm, HDD)  → 温层 1~30 天
#   es-cold (data_cold, HDD)  → 冷层 30 天+（可搜索快照 → 对象存储）
#
# 核心：每个阶段的 allocate.include._tier 必须与目标节点 node.roles 匹配；
#       而"物理上在 SSD 还是 HDD"由该节点的 path.data 挂载点决定。
#
# 用法: bash setup-ilm.sh [ES地址，默认 localhost:9200]
# ================================================================
set -e
ES=${1:-http://localhost:9200}
REPO="audit-frozen-repo"
BUCKET="audit-archive"

echo "0/4 检查集群节点 tier 是否就绪..."
# 注意：_cat/nodes 的 node.roles 列是单字母缩写（h/w/c），必须用 _nodes API 取完整角色名
NODES=$(curl -s "$ES/_nodes?filter_path=nodes.*.name,nodes.*.roles")
echo "$NODES" | head -c 800
for TIER in data_hot data_warm data_cold; do
  if ! echo "$NODES" | grep -q "\"$TIER\""; then
    echo "错误：集群中没有角色为 $TIER 的节点。请先启动 docker-compose.tiered.yml，勿用单节点 ES。"
    exit 1
  fi
done
echo "三个 tier 节点均已就绪。"

echo ""
echo "1/4 创建对象存储快照仓库（冻结层/归档层，需安装 repository-s3 插件）..."
curl -s -X PUT "$ES/_snapshot/$REPO" -H 'Content-Type: application/json' -d "{
  \"type\": \"s3\",
  \"settings\": {
    \"bucket\": \"$BUCKET\",
    \"endpoint\": \"http://minio:9000\",
    \"path_style_access\": true,
    \"compress\": true
  }
}" | head -c 300

echo ""
echo ""
echo "2/4 创建介质感知 ILM 策略..."
curl -s -X PUT "$ES/_ilm/policy/audit-log-policy" -H 'Content-Type: application/json' -d '{
  "policy": {
    "phases": {
      "hot": {
        "min_age": "0ms",
        "actions": {
          "rollover": { "max_age": "1d", "max_primary_shard_size": "50gb" },
          "set_priority": { "priority": 100 },
          "allocate": {
            "include": { "_tier": "data_hot" },
            "require": { "disk": "ssd" }
          }
        }
      },
      "warm": {
        "min_age": "1d",
        "actions": {
          "set_priority": { "priority": 50 },
          "allocate": {
            "number_of_replicas": 0,
            "include": { "_tier": "data_warm" },
            "require": { "disk": "hdd" }
          },
          "forcemerge": { "max_num_segments": 1 }
        }
      },
      "cold": {
        "min_age": "30d",
        "actions": {
          "set_priority": { "priority": 0 },
          "allocate": {
            "number_of_replicas": 0,
            "include": { "_tier": "data_cold" },
            "require": { "disk": "hdd" }
          },
          "searchable_snapshot": {
            "snapshot_repository": "audit-frozen-repo",
            "force_merge_index": true
          }
        }
      },
      "delete": {
        "min_age": "3650d",
        "actions": { "delete": {} }
      }
    }
  }
}' | head -c 300

echo ""
echo ""
echo "3/4 创建索引模板（初始分片强制落在 SSD 热节点 + 绑定 ILM）..."
curl -s -X PUT "$ES/_index_template/audit-log-template" -H 'Content-Type: application/json' -d '{
  "index_patterns": ["audit-log-*"],
  "priority": 500,
  "template": {
    "settings": {
      "index.lifecycle.name": "audit-log-policy",
      "index.lifecycle.rollover_alias": "audit-log-write",
      "index.codec": "best_compression",
      "index.number_of_shards": 3,
      "index.number_of_replicas": 1,
      "index.routing.allocation.include._tier": "data_hot",
      "index.routing.allocation.require.disk": "ssd"
    },
    "mappings": {
      "properties": {
        "@timestamp": { "type": "date" },
        "eventId": { "type": "keyword" },
        "logType": { "type": "keyword" },
        "vendor": { "type": "keyword" },
        "sourceIp": { "type": "ip" },
        "destIp": { "type": "ip" },
        "userName": { "type": "keyword" },
        "threatLevel": { "type": "byte" },
        "riskScore": { "type": "integer" },
        "rawMessage": { "type": "text", "analyzer": "standard" },
        "geoCountry": { "type": "keyword" },
        "geoCity": { "type": "keyword" }
      }
    }
  }
}' | head -c 300

echo ""
echo ""
echo "4/4 创建可写别名（rollover 起点，必须在 hot 节点）..."
curl -s -X PUT "$ES/audit-log-000001" -H 'Content-Type: application/json' -d '{
  "aliases": { "audit-log-write": { "is_write_index": true } }
}' | head -c 300

echo ""
echo ""
echo "=== 配置完成 ==="
echo "  Hot  (SSD): node.roles=data_hot, attr.disk=ssd, 挂载 SSD_ROOT  → 0~1 天"
echo "  Warm (HDD): node.roles=data_warm, attr.disk=hdd, 挂载 HDD_ROOT → 1~30 天"
echo "  Cold (HDD): node.roles=data_cold, attr.disk=hdd, 可搜索快照  → 30 天+"
echo "  Delete:     3650 天到期自动删除"
echo ""
echo "验证分片实际落盘位置: bash verify-tiering.sh $ES"
echo "查看策略: curl -s '$ES/_ilm/policy/audit-log-policy?pretty'"
