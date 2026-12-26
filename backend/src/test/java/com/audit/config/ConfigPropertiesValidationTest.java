package com.audit.config;

import com.audit.search.SearchProperties;
import com.audit.soar.SoarProperties;
import com.audit.storage.lifecycle.LifecycleStorageProperties;
import com.audit.ueba.UebaProperties;
import jakarta.validation.ConstraintViolation;
import jakarta.validation.Validation;
import jakarta.validation.Validator;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * CFG-01：@ConfigurationProperties 类的 Jakarta Bean Validation 注解校验测试。
 * 默认值必须全部通过（dev/test 可启动），非法值必须产生约束违反且提示包含配置键。
 */
class ConfigPropertiesValidationTest {

    private static Validator validator;

    @BeforeAll
    static void init() {
        validator = Validation.buildDefaultValidatorFactory().getValidator();
    }

    private static void assertNoViolation(Object bean) {
        Set<ConstraintViolation<Object>> violations = validator.validate(bean);
        assertTrue(violations.isEmpty(), () -> "默认值应通过校验，实际违反: " + violations);
    }

    private static void assertViolation(Object bean, String keyFragment) {
        Set<ConstraintViolation<Object>> violations = validator.validate(bean);
        assertTrue(violations.stream().anyMatch(v -> v.getMessage().contains(keyFragment)),
                () -> "应存在包含 " + keyFragment + " 的约束违反，实际: " + violations);
    }

    @Test
    void defaultValuesPassValidation() {
        assertNoViolation(new SearchProperties());
        assertNoViolation(new ThreatIntelProperties());
        assertNoViolation(new SoarProperties());
        assertNoViolation(new UebaProperties());
        assertNoViolation(new LifecycleStorageProperties());
        assertNoViolation(new StorageTierProperties());
    }

    @Test
    void searchPropertiesRejectsIllegalValues() {
        SearchProperties p = new SearchProperties();
        p.setEngine("oracle");
        assertViolation(p, "audit.search.engine");

        SearchProperties p2 = new SearchProperties();
        p2.setEsBulkSize(0);
        assertViolation(p2, "audit.search.es-bulk-size");

        SearchProperties p3 = new SearchProperties();
        p3.setEsAnalyzer("custom-analyzer");
        assertViolation(p3, "audit.search.es-analyzer");

        SearchProperties p4 = new SearchProperties();
        p4.setScheduleRunRetentionDays(-1);
        assertViolation(p4, "audit.search.schedule-run-retention-days");

        SearchProperties ok = new SearchProperties();
        ok.setEngine("ELASTICSEARCH");
        assertTrue(validator.validate(ok).isEmpty());
    }

    @Test
    void threatIntelPropertiesRejectsIllegalValues() {
        ThreatIntelProperties p = new ThreatIntelProperties();
        p.setMinConfidence(101);
        assertViolation(p, "audit.threat-intel.min-confidence");

        ThreatIntelProperties p2 = new ThreatIntelProperties();
        p2.setMispEnabled(true);
        p2.setMispUrl("");
        assertViolation(p2, "audit.threat-intel.misp-url");

        ThreatIntelProperties p3 = new ThreatIntelProperties();
        p3.setTaxiiUrl("ftp://example.com");
        assertViolation(p3, "audit.threat-intel.taxii-url");
    }

    @Test
    void soarPropertiesRejectsIllegalValues() {
        SoarProperties p = new SoarProperties();
        p.setParallelThreads(0);
        assertViolation(p, "audit.soar.parallel-threads");

        SoarProperties p2 = new SoarProperties();
        p2.setCleanupBatchSize(2001);
        assertViolation(p2, "audit.soar.cleanup-batch-size");

        SoarProperties p3 = new SoarProperties();
        p3.setHighRiskRequiredApprovals(3);
        assertViolation(p3, "audit.soar.high-risk-required-approvals");

        // <=0 表示关闭自动清理，属于合法语义
        SoarProperties disabled = new SoarProperties();
        disabled.setRetentionDays(-3);
        assertTrue(validator.validate(disabled).isEmpty());
    }

    @Test
    void uebaPropertiesRejectsIllegalValues() {
        UebaProperties p = new UebaProperties();
        p.setPropagationFactor(1.5);
        assertViolation(p, "audit.ueba.propagation-factor");

        UebaProperties p2 = new UebaProperties();
        p2.setRiskMaxSignals(0);
        assertViolation(p2, "audit.ueba.risk-max-signals");

        UebaProperties p3 = new UebaProperties();
        p3.setTrainCron(" ");
        assertViolation(p3, "audit.ueba.train-cron");
    }

    @Test
    void lifecyclePropertiesRejectsIllegalValues() {
        LifecycleStorageProperties p = new LifecycleStorageProperties();
        p.setGzipLevel(10);
        assertViolation(p, "audit.lifecycle.gzip-level");

        LifecycleStorageProperties p2 = new LifecycleStorageProperties();
        p2.getBackup().setType("s3");
        assertViolation(p2, "audit.lifecycle.backup.type");

        LifecycleStorageProperties p3 = new LifecycleStorageProperties();
        p3.getCapacity().setWarnPercent(95);
        p3.getCapacity().setCriticalPercent(90);
        assertViolation(p3, "audit.lifecycle.capacity");
    }

    @Test
    void storageTierPropertiesRejectsIllegalValues() {
        StorageTierProperties p = new StorageTierProperties();
        p.setCompression("zip");
        assertViolation(p, "audit.storage.compression");

        StorageTierProperties p2 = new StorageTierProperties();
        StorageTierProperties.Tier tier = new StorageTierProperties.Tier();
        tier.setMedium("tape");
        tier.setRetentionDays(0);
        tier.setIlmPhase("unknown");
        p2.getTiers().put("hot", tier);
        Set<ConstraintViolation<StorageTierProperties>> violations = validator.validate(p2);
        assertTrue(violations.size() >= 3, () -> "嵌套 Tier 非法值应全部被校验: " + violations);

        StorageTierProperties p3 = new StorageTierProperties();
        StorageTierProperties.StreamPolicy policy = new StorageTierProperties.StreamPolicy();
        policy.setStream(" ");
        policy.setRetentionDays(0);
        p3.getStreamPolicies().add(policy);
        Set<ConstraintViolation<StorageTierProperties>> policyViolations = validator.validate(p3);
        assertTrue(policyViolations.size() >= 2, () -> "StreamPolicy 非法值应被校验: " + policyViolations);
    }
}
