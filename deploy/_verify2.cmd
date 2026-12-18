echo ===cloud-init after scrub===
sudo cat /etc/netplan/50-cloud-init.yaml | grep -A2 "enp3s0" | head -6
echo === connectivity ===
ping -c 2 -W 2 192.168.100.254 | tail -2
