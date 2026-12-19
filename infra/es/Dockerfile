# 带 IK 中文分词的 Elasticsearch 镜像（仅在使用 ik_smart / ik_max_word 时需要）
# IK 版本必须与 Elasticsearch 版本严格一致；默认 ES 8.12.2 对应 IK 8.12.2。
# 构建：docker compose -f docker-compose.full.yml -f docker-compose.ik.yml up -d --build
ARG ES_VERSION=8.12.2
FROM docker.elastic.co/elasticsearch/elasticsearch:${ES_VERSION}

ARG IK_VERSION=8.12.2
# 国内可用 get.infini.cloud 分发地址；离线环境可改为 COPY 本地 zip 后 install --batch file:///...
RUN bin/elasticsearch-plugin install --batch \
    https://get.infini.cloud/elasticsearch/analysis-ik/${IK_VERSION}
