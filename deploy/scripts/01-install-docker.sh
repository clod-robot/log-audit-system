#!/usr/bin/env bash
# 在目标机安装 Docker Engine + Compose v2（Ubuntu 24.04）
# 使用阿里云 apt 镜像；已安装则跳过。幂等。
set -euo pipefail

echo "[1/6] 安装前置依赖"
apt-get update -y
DEBIAN_FRONTEND=noninteractive apt-get install -y \
  ca-certificates curl wget gnupg lsb-release apt-transport-https \
  software-properties-common python3-pip jq

echo "[2/6] 检查/安装 Docker"
if command -v docker >/dev/null 2>&1; then
  echo "docker 已存在: $(docker --version)"
else
  # 优先用官方仓库（download.docker.com 可达），失败回退 Ubuntu 自带 docker.io
  install -m 0755 -d /etc/apt/keyrings
  if curl -fsSL --max-time 20 https://download.docker.com/linux/ubuntu/gpg \
      | gpg --dearmor -o /etc/apt/keyrings/docker.gpg 2>/dev/null; then
    chmod a+r /etc/apt/keyrings/docker.gpg
    . /etc/os-release
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] \
https://download.docker.com/linux/ubuntu ${VERSION_CODENAME} stable" \
      > /etc/apt/sources.list.d/docker.list
    apt-get update -y
    DEBIAN_FRONTEND=noninteractive apt-get install -y \
      docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
  else
    echo "官方仓库不可用，回退 Ubuntu docker.io + docker-compose-v2"
    DEBIAN_FRONTEND=noninteractive apt-get install -y docker.io docker-compose-v2
  fi
fi
docker --version
docker compose version || docker-compose --version

echo "[3/6] 配置镜像加速与日志轮转"
mkdir -p /etc/docker
cat > /etc/docker/daemon.json <<'EOF'
{
  "registry-mirrors": [
    "https://docker.1ms.run",
    "https://docker.xuanyuan.me",
    "https://registry.docker-cn.com"
  ],
  "log-driver": "json-file",
  "log-opts": { "max-size": "50m", "max-file": "3" },
  "storage-driver": "overlay2"
}
EOF

echo "[4/6] 启动 Docker"
systemctl enable docker
systemctl restart docker
systemctl is-active docker

echo "[5/6] 内核网络参数（Elasticsearch/Kafka 需要）"
cat > /etc/sysctl.d/99-audit.conf <<'EOF'
vm.max_map_count=262144
net.core.somaxconn=65535
net.ipv4.ip_forward=1
EOF
sysctl --system >/dev/null

echo "[6/6] 验证"
docker run --rm hello-world 2>&1 | tail -5 || echo "hello-world 拉取失败（可忽略，稍后拉取业务镜像验证）"
echo "DOCKER_INSTALL_OK"
