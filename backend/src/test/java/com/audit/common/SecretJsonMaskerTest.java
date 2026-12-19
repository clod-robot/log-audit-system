package com.audit.common;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class SecretJsonMaskerTest {

    @Test
    void mask_replacesNestedSecretsButKeepsPlainFields() {
        String raw = "{\"host\":\"smtp.example.com\",\"password\":\"p@ss\",\"nested\":{\"accessKey\":\"AK123\",\"secret\":\"S3cr3t\",\"port\":587},\"list\":[{\"token\":\"T1\",\"name\":\"n1\"}]}";
        String masked = SecretJsonMasker.mask(raw);
        assertTrue(masked.contains("\"host\":\"smtp.example.com\""));
        assertFalse(masked.contains("p@ss"));
        assertFalse(masked.contains("AK123"));
        assertFalse(masked.contains("S3cr3t"));
        assertFalse(masked.contains("T1"));
        assertTrue(masked.contains("\"password\":\"******\""));
        assertTrue(masked.contains("\"accessKey\":\"******\""));
        assertTrue(masked.contains("\"name\":\"n1\""));
    }

    @Test
    void mergeSecrets_backfillsMaskedValuesFromOldConfig() {
        String oldJson = "{\"host\":\"smtp.example.com\",\"password\":\"real-pass\",\"nested\":{\"accessKey\":\"AK\",\"secret\":\"SK\"}}";
        String incoming = "{\"host\":\"smtp2.example.com\",\"password\":\"******\",\"nested\":{\"accessKey\":\"******\",\"secret\":\"\"}}";
        String merged = SecretJsonMasker.mergeSecrets(oldJson, incoming);
        assertTrue(merged.contains("\"host\":\"smtp2.example.com\""));
        assertTrue(merged.contains("\"password\":\"real-pass\""));
        assertTrue(merged.contains("\"accessKey\":\"AK\""));
        assertTrue(merged.contains("\"secret\":\"SK\""));
        assertFalse(merged.contains("******"));
    }

    @Test
    void mergeSecrets_acceptsNewSecretAndDropsUnbackfilledPlaceholder() {
        String oldJson = "{\"host\":\"old\"}";
        String merged = SecretJsonMasker.mergeSecrets(oldJson, "{\"password\":\"new-pass\",\"secret\":\"******\"}");
        assertTrue(merged.contains("\"password\":\"new-pass\""));
        assertFalse(merged.contains("******"));
        assertFalse(merged.contains("\"secret\""));
    }

    @Test
    void nonJsonConfigIsOpaqueMasked() {
        assertEquals("******", SecretJsonMasker.mask("raw-secret-value"));
        assertEquals("raw-secret-value", SecretJsonMasker.mergeSecrets("old", "raw-secret-value"));
        assertEquals("old", SecretJsonMasker.mergeSecrets("old", "******"));
    }
}
