package com.audit.ueba.model;

import java.util.Map;

/**
 * 行为模型实时信号（由 UebaModelService 落库为 behavior_anomaly，并进入实体风险评分）。
 *
 * @param dimension      维度 = 模型编码（PEER_GROUP / SEASONAL_EWMA / FIRST_SEEN / RARE_COMBO）
 * @param subjectType    主体类型 USER / ASSET
 * @param subjectKey     主体标识（用户名 / 主机名）
 * @param anomalyType    异常类型（如 同伴组偏离-操作量 / 首次登录主机）
 * @param deviationScore 偏离分 1-100
 * @param actualValue    实际观测值
 * @param expectedValue  基线期望值
 * @param detail         明细（JSON 落库）
 */
public record BehaviorSignal(String dimension, String subjectType, String subjectKey, String anomalyType,
                             int deviationScore, String actualValue, String expectedValue,
                             Map<String, Object> detail) {
}
