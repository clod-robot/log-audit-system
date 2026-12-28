package com.audit.rule;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.*;

/**
 * EPS 优化：RuleEngine 字面量预过滤的语义等价性验证。
 * 核心不变量：若正则匹配某文本，则该文本（忽略大小写）必须包含至少一个提取出的字面量提示。
 */
class RuleEnginePrefilterTest {

    private static final List<String> SAMPLE_REGEXES = List.of(
            "(?i)fail.*password|authentication failure",
            "(?i)logon failure|failed login",
            "(?i)access denied for user",
            "(?i)vpn.*(fail|reject)",
            "(?i)(stratum\\+(tcp|ssl)://|xmrig|minerd|coinhive)",
            "(?i)(evil|malware|c2|botnet)\\.(com|net|cn)",
            "(?i)ora-01017",
            "(?i)api.*(401|403).*(brute|fail)",
            "(?i)ftp.*(530|login incorrect)",
            "(?i)(dns tunnel|dnscat|iodine)",
            "(?i)login failed for user",
            "[a-z]+[0-9]{2,4}",
            "(?i)abc?def",
            "(?i)(?!safe)delete",
            "(?i)(?<user>admin|root)\\s+login"
    );

    @Test
    void literalHintsAreNecessaryConditionForRegexMatch() {
        for (String regex : SAMPLE_REGEXES) {
            String[] hints = RuleEngine.extractLiteralHints(regex);
            Pattern p = Pattern.compile(regex, Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE);
            for (String text : SAMPLE_TEXT) {
                boolean matched = p.matcher(text).find();
                if (!matched || hints == null) continue;
                String lower = text.toLowerCase(Locale.ROOT);
                boolean anyHint = false;
                for (String hint : hints) {
                    if (lower.contains(hint)) {
                        anyHint = true;
                        break;
                    }
                }
                assertTrue(anyHint,
                        "预过滤漏检: regex=" + regex + " text=" + text + " hints=" + List.of(hints));
            }
        }
    }

    @Test
    void optionalOrNegativeLookaheadRegexDoesNotProduceUnsafeHint() {
        assertNull(RuleEngine.extractLiteralHints("(?!safe)delete"), "负向环视不得提取提示");
        String[] optionalHints = RuleEngine.extractLiteralHints("abc?def");
        assertNotNull(optionalHints, "def 是必需字面量，应保留该提示");
        assertArrayEquals(new String[]{"def"}, optionalHints, "可选量词相邻片段 abc 不得提取提示");
        assertNotNull(RuleEngine.extractLiteralHints("(?i)access denied for user"));
        assertTrue(List.of(RuleEngine.extractLiteralHints("(?i)access denied for user")).contains("access"));
    }

    private static final List<String> SAMPLE_TEXT = List.of(
            "eps_bench_20261228 seq=1 tok=abcdefghijklmnopqrs src_ip=192.168.100.21 user=benchsvc",
            "Failed password for invalid user admin from 10.0.0.1 port 22 ssh2",
            "AUTHENTICATION FAILURE for root",
            "access denied for user 'root'@'localhost'",
            "vpn reject tunnel setup failed",
            "stratum+tcp://pool.minexmr.com:4444",
            "evil.com DNS query blocked",
            "ORA-01017: invalid username/password",
            "api 403 brute force detected",
            "FTP 530 login incorrect",
            "dnscat2 tunnel established",
            "login failed for user sa",
            "abcdef",
            "abdef",
            "delete from users where safe=1",
            "admin login from 1.2.3.4",
            "root login ok"
    );
}
