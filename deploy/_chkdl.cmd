echo "--- 清华 kafka 版本列表 ---"
curl -s https://mirrors.tuna.tsinghua.edu.cn/apache/kafka/ 2>&1 | grep -oE 'href="[0-9][^"/]*/"' | sort -u | tail -8
echo "--- 阿里 kafka 版本列表 ---"
curl -s https://mirrors.aliyun.com/apache/kafka/ 2>&1 | grep -oE 'href="[0-9][^"/]*/"' | sort -u | tail -8
