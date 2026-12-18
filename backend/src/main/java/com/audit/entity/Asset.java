package com.audit.entity;

import lombok.Data;
import java.io.Serializable;
import java.time.LocalDateTime;

/**
 * 资产实体（网络设备/安全设备/服务器/数据库/应用）
 */
@Data
public class Asset implements Serializable {
    private Long id;

    private String assetName;

    /** 资产IP */
    private String assetIp;

    /** 资产类型：网络设备/安全设备/服务器/数据库/应用/终端 */
    private String assetType;

    /** 厂商品牌 */
    private String vendor;

    /** 型号 */
    private String model;

    /** 操作系统 */
    private String os;

    /** 责任人 */
    private String owner;

    /** 重要程度 1-5 */
    private Integer importance;

    /** 状态 1在线 0离线 */
    private Integer status;

    /** 等保定级 1-5 */
    private Integer classifiedLevel;

    /** 生命周期 DISCOVERED已发现/ACTIVE在册/IDLE闲置/RETIRED已退役 */
    private String lifecycleStatus;

    /** 健康状态 NORMAL/WARNING/CRITICAL/UNKNOWN */
    private String healthStatus;

    /** 风险分 0-100（由关联告警与威胁等级汇总） */
    private Integer riskScore;

    /** 关联告警数 */
    private Integer alertCount;

    /** 纳管来源 MANUAL手工/AUTO自动发现/AGENT上报 */
    private String discoverSource;

    /** 最后存活时间 */
    private LocalDateTime lastSeenTime;

    private LocalDateTime updateTime;

    /** 地理信息 */
    private String location;

    /** 标签 */
    private String tags;

    private LocalDateTime createTime;

    private Integer deleted;
}