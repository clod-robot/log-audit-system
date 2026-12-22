#!/usr/bin/env python3
"""NetFlow v5 端到端探测：构造一条 v5 流记录并用 UDP 发到采集端。

字段全部由命令行给出（不内置样例日志）；发送后可通过 --metrics-url 轮询
/api/metrics 的 audit_netflow_packets_received_total / audit_netflow_decoded_total 验证接收。
"""
import argparse
import socket
import struct
import time
import urllib.request


def v5_datagram(src, dst, src_port, dst_port, packets, octets, proto=6):
    ipv4 = lambda s: socket.inet_aton(s)
    header = struct.pack("!HHIIIIBBH", 5, 1, 1000, int(time.time()), 0, 1, 0, 0, 0)
    record = (ipv4(src) + ipv4(dst) + ipv4("0.0.0.0")
              + struct.pack("!HHIIIIHHBBBBHHBBH", 1, 2, packets, octets,
                            800, 900, src_port, dst_port, 0, 0x18, proto, 0, 1, 2, 24, 24, 0))
    return header + record


def v9_datagram(src, dst, src_port, dst_port, packets, octets, proto=6):
    """v9 模板 FlowSet（字段 8/12/7/11/4/2/1/22）+ 数据 FlowSet，字段布局与解析器一致。"""
    ipv4 = lambda s: socket.inet_aton(s)
    header = struct.pack("!HHIIII", 9, 1, 1000, int(time.time()), 1, 7)
    fields = [(8, 4), (12, 4), (7, 2), (11, 2), (4, 1), (2, 4), (1, 4), (22, 4)]
    template = struct.pack("!HHHH", 0, 4 + 4 + len(fields) * 4, 256, len(fields))
    template += b"".join(struct.pack("!HH", fid, flen) for fid, flen in fields)
    record = (ipv4(src) + ipv4(dst) + struct.pack("!HHBIII", src_port, dst_port, proto,
                                                 packets, octets, 800))
    data = struct.pack("!HH", 256, 4 + len(record)) + record
    return header + template + data


def metric(url, name):
    try:
        with urllib.request.urlopen(url, timeout=5) as resp:
            text = resp.read().decode("utf-8", "replace")
        for line in text.splitlines():
            if line.startswith(name + " "):
                return float(line.split()[1])
    except Exception:
        pass
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=2055)
    ap.add_argument("--src", default="192.0.2.10")
    ap.add_argument("--dst", default="198.51.100.20")
    ap.add_argument("--src-port", type=int, default=12345)
    ap.add_argument("--dst-port", type=int, default=443)
    ap.add_argument("--packets", type=int, default=7)
    ap.add_argument("--bytes", dest="octets", type=int, default=700)
    ap.add_argument("--version", type=int, choices=(5, 9), default=5, help="NetFlow 版本")
    ap.add_argument("--metrics-url", default="", help="可选：http://host:8080/api/metrics（需令牌时用 ?token 不在此脚本支持）")
    args = ap.parse_args()

    before = metric(args.metrics_url, "audit_netflow_packets_received_total") if args.metrics_url else None
    builder = v5_datagram if args.version == 5 else v9_datagram
    packet = builder(args.src, args.dst, args.src_port, args.dst_port, args.packets, args.octets)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.sendto(packet, (args.host, args.port))
    print("SENT", len(packet), "bytes to", f"{args.host}:{args.port}")
    if args.metrics_url:
        for _ in range(10):
            time.sleep(1)
            after = metric(args.metrics_url, "audit_netflow_packets_received_total")
            if before is not None and after is not None and after > before:
                print("METRIC_OK", name, before, "->", after)
                return 0
        print("METRIC_TIMEOUT", "netflow.packets_received 未增长（检查 url/令牌/防火墙/启用开关）")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
