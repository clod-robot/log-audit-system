package com.audit.entity;

import lombok.Data;

import java.io.Serializable;
import java.time.LocalDateTime;

/**
 * UEBA 行为模型元数据（R3）：模型参数落库、训练审计。
 * <p>status：UNTRAINED 未训练 / COLD_START 冷启动样本不足 / READY 可检测 / FAILED 训练失败。</p>
 */
@Data
public class UebaModel implements Serializable {

    private Long id;
    /** 模型编码 PEER_GROUP / SEASONAL_EWMA / FIRST_SEEN / RARE_COMBO */
    private String modelCode;
    private String modelName;
    /** 模型类型（与 SPI code 一致） */
    private String modelType;
    /** 1 启用 0 停用 */
    private Integer enabled;
    /** UNTRAINED / COLD_START / READY / FAILED */
    private String status;
    /** 模型参数 JSON（阈值/权重等，可审计） */
    private String paramsJson;
    private Long sampleCount;
    private Integer stateCount;
    /** 版本号：每次训练 +1 */
    private Integer version;
    private LocalDateTime trainWindowStart;
    private LocalDateTime trainWindowEnd;
    private LocalDateTime trainedAt;
    /** 训练触发人（用户名 / SCHEDULER） */
    private String trainedBy;
    private String remark;
    private LocalDateTime createTime;
    private LocalDateTime updateTime;
    private Long deleted;
}
