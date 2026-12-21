package com.audit.entity;

import lombok.Data;

import java.io.Serializable;
import java.time.LocalDateTime;

/**
 * UEBA 模型状态（R3）：按 (模型, 主体, 特征, 分桶) 存放基线参数 / 首次出现 / 稀有统计。
 */
@Data
public class UebaModelState implements Serializable {

    private Long id;
    private String modelCode;
    /** 状态主体类型 GROUP / USER / HOST */
    private String entityType;
    private String entityValue;
    /** 特征名：daily_count / hourly_count / LOGIN_HOST / LOGIN_IP / PROCESS / PORT */
    private String feature;
    /** 分桶：小时(0-23) / 主机名 / IP / 进程名 / 端口 */
    private String bucket;
    /** 均值（或出现次数） */
    private Double statMean;
    /** 方差（或主体总量） */
    private Double statVar;
    private Long sampleCount;
    private String stateJson;
    private LocalDateTime lastTime;
    private LocalDateTime createTime;
    private LocalDateTime updateTime;
    private Long deleted;
}
