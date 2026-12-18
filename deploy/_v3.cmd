echo ===cloud-init enp3s0===
sudo grep -A3 "enp3s0" /etc/netplan/50-cloud-init.yaml || echo "(已移除)"
echo ===disable-cfg===
sudo cat /etc/cloud/cloud.cfg.d/99-disable-network-config.cfg 2>/dev/null || echo "(未创建)"
echo ===addr===
ip -4 addr show dev enp3s0 | grep inet
