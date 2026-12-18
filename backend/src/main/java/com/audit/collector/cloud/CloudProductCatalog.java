package com.audit.collector.cloud;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 云产品目录（30+ 主流云产品）。
 * <p>
 * 每个产品声明：分类、日志来源（SLS/CLS/LTS，空表示需自定义接入）、
 * 以及各云厂商的发现 API 规格（service/version/action + 实例ID/名称字段）。
 * 规格由配置驱动，私有云/专有云可按同一结构扩展，无需改代码。
 */
public final class CloudProductCatalog {

    public static final String ALIYUN = "ALIYUN";
    public static final String TENCENT = "TENCENT";
    public static final String HUAWEI = "HUAWEI";

    public record Spec(String service, String version, String action, String idField, String nameField) {
    }

    public record Product(String code, String name, String category, String logService,
                          Map<String, Spec> specs) {
    }

    private static final List<Product> ALL = new ArrayList<>();
    private static final Map<String, Product> BY_CODE = new LinkedHashMap<>();

    static {
        // ---------- 存储类 ----------
        add("OSS", "对象存储 OSS", "storage", "SLS", spec(ALIYUN, "oss", null, null, "Name", "Name"));
        add("COS", "对象存储 COS", "storage", "CLS", spec(TENCENT, "cos", null, null, "Name", "Name"));
        add("OBS", "对象存储 OBS", "storage", "LTS", spec(HUAWEI, "obs", null, null, "Name", "Name"));
        add("SLS", "日志服务 SLS", "storage", "SLS", spec(ALIYUN, "sls", "2020-12-30", "ListProject", "project", "description"));
        add("CLS", "日志服务 CLS", "storage", "CLS", spec(TENCENT, "cls", "2020-10-16", "DescribeLogsets", "LogsetId", "LogsetName"));
        add("LTS", "云日志服务 LTS", "storage", "LTS", spec(HUAWEI, "lts", "v2", "groups", "log_group_id", "log_group_name"));
        add("NAS", "文件存储 NAS", "storage", null, spec(ALIYUN, "nas", "2017-06-26", "DescribeFileSystems", "FileSystemId", "Description"));
        add("CFS", "文件存储 CFS", "storage", null, spec(TENCENT, "cfs", "2019-07-19", "DescribeCfsFileSystems", "FileSystemId", "FsName"));

        // ---------- 网络类 ----------
        add("CLB", "负载均衡 CLB", "network", "SLS", spec(ALIYUN, "slb", "2014-05-15", "DescribeLoadBalancers", "LoadBalancerId", "LoadBalancerName"),
                spec(TENCENT, "clb", "2017-03-12", "DescribeLoadBalancers", "LoadBalancerId", "LoadBalancerName"));
        add("ALB", "应用型负载均衡 ALB", "network", "SLS", spec(ALIYUN, "alb", "2020-06-16", "ListLoadBalancers", "LoadBalancerId", "LoadBalancerName"));
        add("ELB", "弹性负载均衡 ELB", "network", "LTS", spec(HUAWEI, "elb", "v3", "loadbalancers", "id", "name"));
        add("VPC", "专有网络 VPC", "network", "SLS", spec(ALIYUN, "vpc", "2016-04-28", "DescribeVpcs", "VpcId", "VpcName"),
                spec(TENCENT, "vpc", "2017-03-12", "DescribeVpcs", "VpcId", "VpcName"),
                spec(HUAWEI, "vpc", "v1", "vpcs", "id", "name"));
        add("EIP", "弹性公网 IP", "network", "SLS", spec(ALIYUN, "vpc", "2016-04-28", "DescribeEipAddresses", "AllocationId", "Name"),
                spec(TENCENT, "vpc", "2017-03-12", "DescribeAddresses", "AddressId", "AddressName"));
        add("NAT", "NAT 网关", "network", "SLS", spec(ALIYUN, "vpc", "2016-04-28", "DescribeNatGateways", "NatGatewayId", "Name"),
                spec(TENCENT, "vpc", "2017-03-12", "DescribeNatGateways", "NatGatewayId", "NatGatewayName"));
        add("CDN", "内容分发 CDN", "network", "SLS", spec(ALIYUN, "cdn", "2018-05-10", "DescribeUserDomains", "DomainName", "DomainName"));
        add("DNS", "云解析 DNS", "network", "SLS", spec(ALIYUN, "alidns", "2015-01-09", "DescribeDomains", "DomainName", "DomainName"));
        add("CEN", "云企业网 CEN", "network", "SLS", spec(ALIYUN, "cen", "2017-09-12", "DescribeCens", "CenId", "Name"));
        add("EIP-TC", "弹性公网 IP（腾讯）", "network", "CLS", spec(TENCENT, "vpc", "2017-03-12", "DescribeAddresses", "AddressId", "AddressName"));
        add("DC", "专线接入", "network", "SLS", spec(ALIYUN, "vpc", "2016-04-28", "DescribePhysicalConnections", "PhysicalConnectionId", "Name"));

        // ---------- 数据库类 ----------
        add("RDS", "云数据库 RDS", "database", "SLS", spec(ALIYUN, "rds", "2014-08-15", "DescribeDBInstances", "DBInstanceId", "DBInstanceDescription"),
                spec(TENCENT, "cdb", "2017-03-20", "DescribeDBInstances", "InstanceId", "InstanceName"),
                spec(HUAWEI, "rds", "v3", "instances", "id", "name"));
        add("PolarDB", "云原生数据库 PolarDB", "database", "SLS", spec(ALIYUN, "polardb", "2017-08-01", "DescribeDBClusters", "DBClusterId", "DBClusterDescription"));
        add("Redis", "云数据库 Redis", "database", "SLS", spec(ALIYUN, "r-kvstore", "2015-01-01", "DescribeInstances", "InstanceId", "InstanceName"),
                spec(TENCENT, "redis", "2018-04-12", "DescribeInstances", "InstanceId", "InstanceName"));
        add("MongoDB", "云数据库 MongoDB", "database", "SLS", spec(ALIYUN, "dds", "2015-12-01", "DescribeDBInstances", "DBInstanceId", "DBInstanceDescription"),
                spec(TENCENT, "mongodb", "2019-07-25", "DescribeDBInstances", "InstanceId", "InstanceName"));
        add("PolarDBX", "PolarDB-X 分布式数据库", "database", "SLS", spec(ALIYUN, "drds", "2019-01-23", "DescribeDrdsInstances", "DrdsInstanceId", "Description"));
        add("AnalyticDB", "云原生数据仓库 AnalyticDB", "database", "SLS", spec(ALIYUN, "adb", "2019-03-15", "DescribeDBClusters", "DBClusterId", "DBClusterDescription"));
        add("ES", "Elasticsearch 服务", "database", "SLS", spec(ALIYUN, "elasticsearch", "2017-05-22", "ListInstance", "instanceId", "description"));
        add("DDS", "文档数据库 DDS", "database", "LTS", spec(HUAWEI, "dds", "v3", "instances", "id", "name"));

        // ---------- 安全类 ----------
        add("WAF", "Web 应用防火墙", "security", "SLS", spec(ALIYUN, "waf-openapi", "2019-09-10", "DescribeInstanceInfo", "InstanceId", "InstanceName"),
                spec(TENCENT, "waf", "2018-01-25", "DescribeInstances", "InstanceId", "InstanceName"),
                spec(HUAWEI, "waf", "v1", "instances", "id", "name"));
        add("CloudFirewall", "云防火墙", "security", "SLS", spec(ALIYUN, "cloudfw", "2017-12-07", "DescribeVpcFirewallList", "VpcFirewallId", "VpcFirewallName"));
        add("DDoS", "DDoS 高防", "security", "SLS", spec(ALIYUN, "ddoscoo", "2020-01-01", "DescribeInstanceIds", "InstanceId", "Remark"));
        add("Bastionhost", "堡垒机", "security", "SLS", spec(ALIYUN, "yundun-bastionhost", "2019-12-09", "ListInstances", "InstanceId", "InstanceName"));
        add("ActionTrail", "操作审计 ActionTrail", "security", "SLS", spec(ALIYUN, "actiontrail", "2020-07-06", "DescribeTrails", "Name", "Name"));
        add("KMS", "密钥管理 KMS", "security", "SLS", spec(ALIYUN, "kms", "2016-01-20", "ListKeys", "KeyId", "KeyId"));
        add("SAS", "云安全中心", "security", "SLS", spec(ALIYUN, "sas", "2018-12-03", "DescribeInstances", "InstanceId", "InstanceName"));

        // ---------- 计算/中间件/业务 ----------
        add("ECS", "云服务器 ECS", "compute", "SLS", spec(ALIYUN, "ecs", "2014-05-26", "DescribeInstances", "InstanceId", "InstanceName"),
                spec(TENCENT, "cvm", "2017-03-12", "DescribeInstances", "InstanceId", "InstanceName"),
                spec(HUAWEI, "ecs", "v1", "cloudservers/detail", "id", "name"));
        add("ACK", "容器服务 Kubernetes", "compute", "SLS", spec(ALIYUN, "cs", "2015-12-15", "DescribeClusters", "cluster_id", "name"));
        add("EMR", "E-MapReduce", "compute", null, spec(ALIYUN, "emr", "2016-04-08", "ListClusters", "ClusterId", "ClusterName"));
        add("Kafka", "消息队列 Kafka", "middleware", "SLS", spec(ALIYUN, "alikafka", "2019-12-04", "GetInstanceList", "InstanceId", "Name"));
        add("RabbitMQ", "消息队列 RabbitMQ", "middleware", "SLS", spec(ALIYUN, "amqp-open", "2019-12-12", "ListInstances", "InstanceId", "InstanceName"));
        add("MSE", "微服务引擎 MSE", "middleware", "SLS", spec(ALIYUN, "mse", "2019-05-31", "ListClusters", "ClusterId", "ClusterAliasName"));
        add("RocketMQ", "消息队列 RocketMQ", "middleware", "SLS", spec(ALIYUN, "ons", "2019-02-14", "OnsInstanceBaseInfo", "InstanceId", "InstanceName"));
    }

    private CloudProductCatalog() {
    }

    private static void add(String code, String name, String category, String logService, Spec... specs) {
        Map<String, Spec> map = new LinkedHashMap<>();
        for (Spec s : specs) {
            map.put(providerFor(s), s);
        }
        Product p = new Product(code, name, category, logService, map);
        ALL.add(p);
        BY_CODE.put(code, p);
    }

    private static Spec spec(String provider, String service, String version, String action,
                             String idField, String nameField) {
        return new Spec(provider + "|" + service, version, action, idField, nameField);
    }

    private static String providerFor(Spec s) {
        int idx = s.service().indexOf('|');
        return idx > 0 ? s.service().substring(0, idx) : s.service();
    }

    /** 取产品在该云厂商下的服务名（去掉 provider 前缀） */
    public static String serviceName(Spec s) {
        int idx = s.service().indexOf('|');
        return idx > 0 ? s.service().substring(idx + 1) : s.service();
    }

    public static Product get(String code) {
        return code == null ? null : BY_CODE.get(code.toUpperCase());
    }

    public static List<Product> all() {
        return List.copyOf(ALL);
    }

    public static List<String> categories() {
        return List.of("storage", "network", "database", "security", "compute", "middleware");
    }
}
