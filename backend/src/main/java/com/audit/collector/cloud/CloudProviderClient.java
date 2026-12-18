package com.audit.collector.cloud;

import com.audit.collector.entity.CloudAccount;
import com.fasterxml.jackson.databind.JsonNode;

import java.util.List;
import java.util.Map;

/**
 * 云厂商客户端 SPI（策略模式）：负责凭证换取、区域枚举、资源发现与日志拉取。
 */
public interface CloudProviderClient {

    /** 云厂商代号，见 CloudProductCatalog.ALIYUN/TENCENT/HUAWEI */
    String provider();

    /** 解析访问凭证（配置了 roleArn 时执行 AssumeRole 换取临时凭证） */
    CloudAuth resolveAuth(CloudAccount account);

    /** 账号可用区域；regionScope=ALL 时返回厂商常用区域 */
    List<String> regions(CloudAccount account);

    /** 发现某云产品在某区域的实例 */
    List<DiscoveredResource> discover(CloudAccount account, CloudAuth auth, String productCode, String region);

    /**
     * 拉取云产品日志
     *
     * @param ds     云产品数据源（configJson 中含 project/logstore、logset/topic、group/stream 等）
     * @param auth   凭证
     * @param fromMs 起始时间（毫秒，含）
     * @param toMs   结束时间（毫秒，含）
     * @param limit  单次上限
     */
    List<Map<String, Object>> pullLogs(CloudAuth auth, JsonNode config, long fromMs, long toMs, int limit);

    /** 访问凭证 */
    record CloudAuth(String accessKeyId, String secret, String securityToken, String accountId) {
    }

    /** 发现到的云资源 */
    record DiscoveredResource(String instanceId, String instanceName, String region,
                              Map<String, Object> attributes) {
    }
}
