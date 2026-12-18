mkdir -p /opt/kafka-dl
cd /opt/kafka-dl
# 清华镜像下载 Kafka 3.9.1 (KRaft)
nohup bash -c 'wget -q https://mirrors.tuna.tsinghua.edu.cn/apache/kafka/3.9.1/kafka_2.13-3.9.1.tgz -O /opt/kafka-dl/kafka.tgz && echo DL_OK > /opt/kafka-dl/dl.status || echo DL_FAIL > /opt/kafka-dl/dl.status' >/dev/null 2>&1 &
echo "download started"
sleep 5
ls -la /opt/kafka-dl/
