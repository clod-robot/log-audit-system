#!/usr/bin/env python3
"""把 Mapper 接口上的注解 SQL 迁移到对应 mapper.xml，并清理注解与 import。"""
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
XML_DIR = os.path.join(ROOT, "backend/src/main/resources/mapper")
JAVA = os.path.join(ROOT, "backend/src/main/java")

BLOCKS = {
    "AuditLogMapper": """
  <!-- ===== 大屏 / 行为基线聚合（原注解 SQL） ===== -->
  <select id="countByHour" resultType="java.util.Map">
    SELECT DATE_FORMAT(log_time, '%Y-%m-%d %H') AS bucket, COUNT(*) AS cnt
    FROM audit_log WHERE deleted = 0 AND log_time &gt;= #{from}
    GROUP BY bucket ORDER BY bucket
  </select>

  <select id="userHourHistogram" resultType="java.util.Map">
    SELECT user_name AS k, HOUR(log_time) AS h, COUNT(*) AS c FROM audit_log
    WHERE deleted = 0 AND log_time &gt;= #{from} AND user_name IS NOT NULL AND user_name != ''
    GROUP BY k, h
  </select>

  <select id="userIpDistribution" resultType="java.util.Map">
    SELECT user_name AS k, source_ip AS ip, COUNT(*) AS c FROM audit_log
    WHERE deleted = 0 AND log_time &gt;= #{from} AND user_name IS NOT NULL AND user_name != ''
      AND source_ip IS NOT NULL AND source_ip != ''
    GROUP BY k, ip
  </select>

  <select id="userDailyCount" resultType="java.util.Map">
    SELECT user_name AS k, DATE(log_time) AS d, COUNT(*) AS c FROM audit_log
    WHERE deleted = 0 AND log_time &gt;= #{from} AND user_name IS NOT NULL AND user_name != ''
    GROUP BY k, d
  </select>

  <select id="assetDailyCount" resultType="java.util.Map">
    SELECT host_name AS k, DATE(log_time) AS d, COUNT(*) AS c FROM audit_log
    WHERE deleted = 0 AND log_time &gt;= #{from} AND host_name IS NOT NULL AND host_name != ''
    GROUP BY k, d
  </select>

  <select id="countByUserSince" resultType="long">
    SELECT COUNT(*) FROM audit_log
    WHERE deleted = 0 AND user_name = #{userName} AND log_time &gt;= #{from}
  </select>

  <select id="countByHostSince" resultType="long">
    SELECT COUNT(*) FROM audit_log
    WHERE deleted = 0 AND host_name = #{hostName} AND log_time &gt;= #{from}
  </select>
""",
    "AssetMapper": """
  <!-- ===== 资产发现与风险评分（原注解 SQL） ===== -->
  <select id="candidateIps" resultType="java.util.Map">
    SELECT ip, SUM(cnt) AS cnt, MAX(last_time) AS lastTime FROM (
      SELECT source_ip AS ip, COUNT(*) AS cnt, MAX(create_time) AS last_time FROM audit_log
       WHERE deleted=0 AND create_time &gt;= #{from} AND source_ip IS NOT NULL AND source_ip &lt;&gt; '' GROUP BY source_ip
      UNION ALL
      SELECT dest_ip AS ip, COUNT(*) AS cnt, MAX(create_time) AS last_time FROM audit_log
       WHERE deleted=0 AND create_time &gt;= #{from} AND dest_ip IS NOT NULL AND dest_ip &lt;&gt; '' GROUP BY dest_ip
      UNION ALL
      SELECT host_ip AS ip, COUNT(*) AS cnt, MAX(last_heartbeat) AS last_time FROM collect_agent
       WHERE deleted=0 AND host_ip IS NOT NULL AND host_ip &lt;&gt; '' GROUP BY host_ip
    ) t GROUP BY ip ORDER BY cnt DESC LIMIT 500
  </select>

  <select id="alertRiskByIp" resultType="java.util.Map">
    SELECT ip, COUNT(*) AS cnt, COALESCE(MAX(threat_level),0) AS maxLevel,
           COALESCE(SUM(risk_score),0) AS totalScore FROM (
      SELECT source_ip AS ip, threat_level, risk_score FROM alert_event WHERE deleted=0 AND source_ip IS NOT NULL
      UNION ALL
      SELECT dest_ip AS ip, threat_level, risk_score FROM alert_event WHERE deleted=0 AND dest_ip IS NOT NULL
    ) t GROUP BY ip
  </select>

  <select id="riskTop" resultType="java.util.Map">
    SELECT asset_name AS name, asset_ip AS ip, classified_level AS level,
           lifecycle_status AS status, risk_score AS score, alert_count AS alertCount
    FROM asset WHERE deleted=0 ORDER BY COALESCE(risk_score,0) DESC LIMIT 20
  </select>
""",
    "AlertEventMapper": """
  <!-- ===== 告警聚合统计（原注解 SQL） ===== -->
  <select id="countByLevel" resultType="java.util.Map">
    SELECT threat_level AS threatLevel, COUNT(*) AS cnt FROM alert_event WHERE deleted = 0 GROUP BY threat_level
  </select>

  <select id="countByType" resultType="java.util.Map">
    SELECT alert_type AS alertType, COUNT(*) AS cnt FROM alert_event WHERE deleted = 0
    GROUP BY alert_type ORDER BY cnt DESC LIMIT 10
  </select>

  <select id="countByGeo" resultType="java.util.Map">
    SELECT COALESCE(NULLIF(geo_country, ''), '未知') AS geoCountry, COUNT(*) AS cnt
    FROM alert_event WHERE deleted = 0 GROUP BY geoCountry ORDER BY cnt DESC LIMIT 8
  </select>

  <select id="countByHour" resultType="java.util.Map">
    SELECT DATE_FORMAT(event_time, '%Y-%m-%d %H') AS bucket, COUNT(*) AS cnt
    FROM alert_event WHERE deleted = 0 AND event_time &gt;= #{from}
    GROUP BY bucket ORDER BY bucket
  </select>
""",
    "SecurityRuleMapper": """
  <!-- ===== 规则命中计数（原注解 SQL） ===== -->
  <update id="incrementHitCount">
    UPDATE security_rule SET hit_count = hit_count + 1, last_hit_time = NOW() WHERE id = #{id}
  </update>
""",
}

SITUATION_XML = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE mapper PUBLIC "-//mybatis.org//DTD Mapper 3.0//EN" "http://mybatis.org/dtd/mybatis-3-mapper.dtd">
<mapper namespace="com.audit.analyze.situation.SituationMapper">

  <select id="archiveSummary" resultType="java.util.Map">
    SELECT COALESCE(SUM(record_count),0) AS archivedRecords,
           COALESCE(SUM(raw_bytes),0) AS rawBytes, COALESCE(SUM(compressed_bytes),0) AS compressedBytes,
           COUNT(*) AS archiveCount
    FROM log_archive_manifest WHERE status IS NOT NULL
  </select>

  <select id="retentionByVolume" resultType="java.util.Map">
    SELECT storage_volume AS name, COUNT(*) AS archives,
           COALESCE(SUM(record_count),0) AS records, COALESCE(SUM(compressed_bytes),0) AS bytes
    FROM log_archive_manifest WHERE storage_volume IS NOT NULL AND storage_volume &lt;&gt; ''
    GROUP BY storage_volume ORDER BY bytes DESC
  </select>

  <select id="assetLevelDistribution" resultType="java.util.Map">
    SELECT classified_level AS level, COUNT(*) AS cnt FROM asset
    WHERE deleted=0 AND classified_level IS NOT NULL GROUP BY classified_level ORDER BY classified_level
  </select>

  <select id="assetLifecycleDistribution" resultType="java.util.Map">
    SELECT lifecycle_status AS status, COUNT(*) AS cnt FROM asset WHERE deleted=0
    GROUP BY lifecycle_status ORDER BY cnt DESC
  </select>

  <select id="alertHandlingDistribution" resultType="java.util.Map">
    SELECT CASE WHEN status=0 THEN 'PENDING' WHEN status=1 THEN 'PROCESSING' ELSE 'CLOSED' END AS status,
           COUNT(*) AS cnt FROM alert_event WHERE deleted=0 GROUP BY status
  </select>

  <select id="latestCompliance" resultType="java.util.Map">
    SELECT standard_code AS standardCode, score, total_checks AS totalChecks,
           compliant_count AS compliantCount, non_compliant_count AS nonCompliantCount,
           create_time AS createTime FROM compliance_assessment WHERE deleted=0 AND id IN
      (SELECT MAX(id) FROM compliance_assessment WHERE deleted=0 GROUP BY standard_code)
    ORDER BY score DESC
  </select>

  <select id="templateCount" resultType="java.util.Map">
    SELECT COUNT(*) AS cnt FROM report_template WHERE enabled=1 AND deleted=0
  </select>

  <select id="reportRecordCount" resultType="java.util.Map">
    SELECT COUNT(*) AS cnt FROM report_record WHERE deleted=0
  </select>

  <select id="onlineAgentCount" resultType="java.util.Map">
    SELECT COUNT(*) AS cnt FROM collect_agent WHERE deleted=0 AND status=1
  </select>

  <select id="topRiskAssets" resultType="java.util.Map">
    SELECT asset_name AS name, asset_ip AS ip, risk_score AS score, alert_count AS alertCount
    FROM asset WHERE deleted=0 ORDER BY COALESCE(risk_score,0) DESC LIMIT 10
  </select>

  <select id="logRetentionTrend" resultType="java.util.Map">
    SELECT DATE_FORMAT(create_time,'%Y-%m-%d') AS day, COUNT(*) AS cnt FROM audit_log
    WHERE deleted=0 AND create_time &gt;= DATE_SUB(CURDATE(), INTERVAL 7 DAY) GROUP BY day ORDER BY day
  </select>

  <select id="earliestLogTime" resultType="java.util.Map">
    SELECT COALESCE(MIN(create_time), NOW()) AS earliest FROM audit_log WHERE deleted=0
  </select>

</mapper>
"""


def strip_annotations(path):
    with open(path, "r", encoding="utf-8") as fh:
        text = fh.read()
    # 删除 @Select/@Update/@Delete/@Insert 注解（可能多行拼接）
    text = re.sub(r"@(Select|Update|Delete|Insert)\s*\((?:[^()]|\([^()]*\))*\)\s*\n", "", text)
    text = re.sub(r"^import org\.apache\.ibatis\.annotations\.(Select|Update|Delete|Insert);\n", "", text, flags=re.M)
    text = re.sub(r"\n{3,}", "\n\n", text)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def main():
    for mapper, block in BLOCKS.items():
        xml_path = os.path.join(XML_DIR, mapper + ".xml")
        with open(xml_path, "r", encoding="utf-8") as fh:
            xml = fh.read()
        if "<!-- ===== " in xml:
            print(f"  跳过已迁移: {mapper}")
            continue
        xml = xml.replace("</mapper>", block + "\n</mapper>")
        with open(xml_path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(xml)
        print(f"  已迁移 XML: {mapper}")

    sit_xml = os.path.join(XML_DIR, "SituationMapper.xml")
    with open(sit_xml, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(SITUATION_XML)
    print("  已生成 SituationMapper.xml")

    targets = [
        os.path.join(JAVA, "com/audit/mapper/AuditLogMapper.java"),
        os.path.join(JAVA, "com/audit/mapper/AssetMapper.java"),
        os.path.join(JAVA, "com/audit/mapper/AlertEventMapper.java"),
        os.path.join(JAVA, "com/audit/mapper/SecurityRuleMapper.java"),
        os.path.join(JAVA, "com/audit/analyze/situation/SituationMapper.java"),
    ]
    for t in targets:
        strip_annotations(t)
        print("  已清理注解:", os.path.basename(t))


if __name__ == "__main__":
    main()
