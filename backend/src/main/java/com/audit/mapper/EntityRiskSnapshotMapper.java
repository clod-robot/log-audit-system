package com.audit.mapper;

import com.audit.entity.EntityRiskSnapshot;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

/** 实体风险快照 Mapper（R3） */
@Mapper
public interface EntityRiskSnapshotMapper extends BaseMapper<EntityRiskSnapshot> {

    /** 批量 upsert 快照（唯一键 entity_type + entity_value + deleted） */
    int batchUpsert(@Param("list") List<EntityRiskSnapshot> list);

    /** 删除非本次批次的旧快照（当前视图只保留最新一次重算结果） */
    int deleteStale(@Param("batchTime") LocalDateTime batchTime);

    EntityRiskSnapshot selectByEntity(@Param("entityType") String entityType,
                                      @Param("entityValue") String entityValue);

    List<EntityRiskSnapshot> selectPageRisk(@Param("entityType") String entityType,
                                            @Param("minScore") Integer minScore,
                                            @Param("keyword") String keyword,
                                            @Param("offset") long offset,
                                            @Param("limit") long limit);

    long countPageRisk(@Param("entityType") String entityType,
                       @Param("minScore") Integer minScore,
                       @Param("keyword") String keyword);

    /* ===== G4 数据范围版本：SELF 仅 USER 实体且 entity_value=当前账号；NODE 默认拒绝 ===== */

    List<EntityRiskSnapshot> selectPageRiskScoped(@Param("entityType") String entityType,
                                                  @Param("minScore") Integer minScore,
                                                  @Param("keyword") String keyword,
                                                  @Param("scope") com.audit.security.DataScopeHelper.Scope scope,
                                                  @Param("offset") long offset,
                                                  @Param("limit") long limit);

    long countPageRiskScoped(@Param("entityType") String entityType,
                             @Param("minScore") Integer minScore,
                             @Param("keyword") String keyword,
                             @Param("scope") com.audit.security.DataScopeHelper.Scope scope);

    List<EntityRiskSnapshot> selectTopRiskScoped(@Param("entityType") String entityType,
                                                 @Param("limit") int limit,
                                                 @Param("scope") com.audit.security.DataScopeHelper.Scope scope);

    Map<String, Object> summaryScoped(@Param("scope") com.audit.security.DataScopeHelper.Scope scope);

    List<Map<String, Object>> countByTypeScoped(@Param("scope") com.audit.security.DataScopeHelper.Scope scope);

    List<EntityRiskSnapshot> selectTopRisk(@Param("entityType") String entityType,
                                           @Param("limit") int limit);

    /** 总览：total / critical(>=80) / high(>=60) / medium(>=40) / low(>=20) / avgScore / maxScore */
    Map<String, Object> summary();

    /** 按实体类型聚合：entityType / cnt / avgScore / maxScore */
    List<Map<String, Object>> countByType();

    EntityRiskSnapshot selectLatestCalc();
}
