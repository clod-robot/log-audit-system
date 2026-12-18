sudo cat /etc/netplan/90-logaudit-network.yaml 2>/dev/null
echo ===
ls /etc/netplan/
echo ===
sudo cat /etc/netplan/00-installer-config.yaml 2>/dev/null
echo ===MAC===
ip -j addr show dev enp3s0 | head -c 400
