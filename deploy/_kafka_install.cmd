set -e
echo '=== [1/5] 解压 Kafka ==='
cd /opt
if [ ! -d /opt/kafka ]; then
  tar -xzf /opt/kafka-dl/kafka.tgz
  mv kafka_2.13-4.2.2 kafka
fi
ls /opt/kafka/bin/kafka-server-start.sh && echo "kafka extracted"
mkdir -p /opt/kafka/data
echo '=== [2/5] KRaft server.properties ==='
cat > /opt/kafka/config/server-21.properties <<'CONF'
process.roles=broker,controller
node.id=1
controller.quorum.voters=1@127.0.0.1:9093
listeners=PLAINTEXT://0.0.0.0:9092,CONTROLLER://0.0.0.0:9093
inter.broker.listener.name=PLAINTEXT
advertised.listeners=PLAINTEXT://127.0.0.1:9092
controller.listener.names=CONTROLLER
listener.security.protocol.map=CONTROLLER:PLAINTEXT,PLAINTEXT:PLAINTEXT
log.dirs=/opt/kafka/data
num.partitions=3
offsets.topic.replication.factor=1
transaction.state.log.replication.factor=1
transaction.state.log.min.isr=1
group.initial.rebalance.delay.ms=0
log.retention.hours=168
CONF
echo '=== [3/5] KRaft 格式化存储 ==='
KUID=$( /opt/kafka/bin/kafka-storage.sh random-uuid )
/opt/kafka/bin/kafka-storage.sh format -t "$KUID" -c /opt/kafka/config/server-21.properties --standalone 2>&1 | tail -2
echo '=== [4/5] systemd 服务 ==='
cat > /etc/systemd/system/kafka.service <<'UNIT'
[Unit]
Description=Apache Kafka (KRaft single-node)
After=network.target

[Service]
Type=simple
User=root
Environment=KAFKA_HEAP_OPTS=-Xms512m -Xmx1g
ExecStart=/opt/kafka/bin/kafka-server-start.sh /opt/kafka/config/server-21.properties
ExecStop=/opt/kafka/bin/kafka-server-stop.sh
Restart=on-failure
RestartSec=10
LimitNOFILE=100000

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now kafka
echo '=== [5/5] 启动验证 ==='
for i in $(seq 1 30); do
  sleep 1
  /opt/kafka/bin/kafka-broker-api-versions.sh --bootstrap-server 127.0.0.1:9092 >/dev/null 2>&1 && break
done
/opt/kafka/bin/kafka-topics.sh --bootstrap-server 127.0.0.1:9092 --list && echo "KAFKA_READY"
