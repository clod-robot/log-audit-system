package com.audit.mapper;

import com.audit.entity.Asset;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

@Mapper
public interface AssetMapper extends BaseMapper<Asset> {

    /** 资产总数 */
    long countAll();

    /** 按状态统计（1 在线 / 0 离线） */
    long countByStatus(@Param("status") Integer status);

    /** 从日志中提取候选资产 IP（源/目的双向汇总） */
    List<Map<String, Object>> candidateIps(@Param("from") LocalDateTime from);

    /** 按 IP 汇总告警风险，用于资产风险评分 */
    List<Map<String, Object>> alertRiskByIp();

    List<Map<String, Object>> riskTop();

    /** 全量资产（含风险评分刷新用） */
    List<Asset> selectAll();

    /** 仅查 IP 列（轻量，自动发现去重用） */
    List<Asset> selectAllIps();

    /** 待探测资产（未退役，限条数） */
    List<Asset> selectProbeCandidates(@Param("limit") int limit);

    /** 批量插入（自动发现，调用方补齐 id/create_time/deleted） */
    int insertBatch(@Param("list") List<Asset> list);

    /** 批量更新探测结果（status/health_status/last_seen_time） */
    int updateProbeBatch(@Param("list") List<Asset> list);

    /** 批量更新风险评分（risk_score/alert_count/health_status） */
    int updateRiskBatch(@Param("list") List<Asset> list);
}
