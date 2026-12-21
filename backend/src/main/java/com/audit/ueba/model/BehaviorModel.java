package com.audit.ueba.model;

import java.time.LocalDateTime;
import java.util.List;

/**
 * UEBA 行为模型 SPI：可插拔、可离线训练。
 * <p>实现类注册为 Spring Bean 即自动参与训练与实时检测；
 * 训练产出的状态由 {@link com.audit.ueba.UebaModelService} 统一落库（ueba_model_state）。</p>
 */
public interface BehaviorModel {

    /** 模型编码（与 ueba_model.model_code、behavior_anomaly.dimension 一致） */
    String code();

    /** 模型名称 */
    String name();

    /** 模型类型 */
    String type();

    /** 默认参数（落库到 ueba_model.params_json，可审计） */
    java.util.Map<String, Object> defaultParams();

    /**
     * 离线训练：基于 [from, to) 的历史日志计算模型状态。
     *
     * @param params 模型参数（已合并默认值）
     */
    TrainResult train(LocalDateTime from, LocalDateTime to, java.util.Map<String, Object> params);

    /**
     * 实时检测：对一条新入库日志评估，返回 0..N 个行为信号（冷启动/样本不足/不适用时返回空列表）。
     */
    List<BehaviorSignal> detect(com.audit.entity.AuditLog log, java.util.Map<String, Object> params);

    /**
     * 训练结果。
     *
     * @param states      产出的状态列表（id/时间由 UebaStates 生成）
     * @param sampleCount 训练样本量（用于服务级冷启动判定）
     * @param ready       模型自身是否达到可检测条件（如同伴组用户数足够）
     * @param remark      训练说明
     */
    record TrainResult(List<com.audit.entity.UebaModelState> states, long sampleCount, boolean ready, String remark) {
    }
}
