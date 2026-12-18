cd /opt/kafka-dl
rm -f dl.status kafka.tgz
nohup bash -c 'wget -q https://mirrors.aliyun.com/apache/kafka/4.2.2/kafka_2.13-4.2.2.tgz -O /opt/kafka-dl/kafka.tgz && echo DL_OK > /opt/kafka-dl/dl.status || echo DL_FAIL > /opt/kafka-dl/dl.status' >/dev/null 2>&1 &
echo "download restarted"
