package com.audit.entity;

import lombok.Data;
import java.io.Serializable;
import java.time.LocalDateTime;

/**
 * 行为基线实体（机器学习式统计建模）
 * <p>
 * 按主体（用户/资产）+ 维度（登录时段/操作频率/登录来源/流量）建模，
 * baselineJson 保存直方图或统计参数，供实时偏离检测。
 */
@Data
public class BehaviorBaseline implements Serializable {
    private Long id;

    /** 主体类型：USER 用户 / ASSET 资产 */
    private String subjectType;

    /** 主体标识（用户名或主机名/IP） */
    private String subjectKey;

    /** 建模维度：LOGIN_HOUR 登录时段 / OP_FREQ 操作频率 / LOGIN_IP 登录来源 / TRAFFIC 流量 */
    private String dimension;

    /** 基线数据 JSON（直方图/均值方差/来源集合） */
    private String baselineJson;

    /** 样本数量 */
    private Long sampleCount;

    /** 日均值（频率/流量类维度） */
    private Double meanValue;

    /** 日标准差 */
    private Double stdValue;

    private LocalDateTime lastTrainTime;

    private LocalDateTime createTime;

    private LocalDateTime updateTime;
}