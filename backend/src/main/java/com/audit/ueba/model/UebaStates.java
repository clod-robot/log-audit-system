package com.audit.ueba.model;

import com.audit.mybatis.IdGen;
import com.audit.entity.UebaModelState;

import java.time.LocalDateTime;

/** UEBA 模型状态构造工具：统一填充主键、时间与逻辑删除标记。 */
public final class UebaStates {

    private UebaStates() {
    }

    public static UebaModelState of(String modelCode, String entityType, String entityValue, String feature,
                                    String bucket, Double statMean, Double statVar, Long sampleCount,
                                    String stateJson, LocalDateTime lastTime) {
        UebaModelState s = new UebaModelState();
        s.setId(IdGen.nextId());
        s.setModelCode(modelCode);
        s.setEntityType(entityType);
        s.setEntityValue(trunc(entityValue, 128));
        s.setFeature(feature);
        s.setBucket(bucket == null ? "" : trunc(bucket, 128));
        s.setStatMean(statMean);
        s.setStatVar(statVar);
        s.setSampleCount(sampleCount == null ? 0L : sampleCount);
        s.setStateJson(stateJson);
        s.setLastTime(lastTime);
        LocalDateTime now = LocalDateTime.now();
        s.setCreateTime(now);
        s.setUpdateTime(now);
        s.setDeleted(0L);
        return s;
    }

    public static String trunc(String s, int max) {
        if (s == null) return null;
        return s.length() <= max ? s : s.substring(0, max);
    }
}
