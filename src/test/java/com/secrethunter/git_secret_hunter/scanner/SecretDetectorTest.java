package com.secrethunter.git_secret_hunter.scanner;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

class SecretDetectorTest {

    private final SecretDetector detector = new SecretDetector();

    static Stream<Arguments> secrets() {
        return Stream.of(
            Arguments.of("a.go", "smtpPassword := \"Qx7.kL9!m\"", "Qx7.kL9!m"),
            Arguments.of("a.go", "cfg := Config{Password: \"S3cr3t#99\"}", "S3cr3t#99"),
            Arguments.of("a.go", "Password string = \"SuperSecretPassword\"", "SuperSecretPassword"),
            Arguments.of("a.ts", "const apiKey: string = \"a8f5f167f44f4964\";", "a8f5f167f44f4964"),
            Arguments.of("a.java", "if (password.equals(x) || password == \"hunter2!\") {", "hunter2!"),
            Arguments.of("config.json", "  \"password\": \"P@ss#word1\",", "P@ss#word1"),
            Arguments.of(".env", "TOKEN=abc123def", "abc123def"),
            Arguments.of(".env", "DB_PASSWORD=abc123!", "abc123!"),
            Arguments.of("docker-compose.yml", "      POSTGRES_PASSWORD: postgres", "postgres"),
            Arguments.of("docker-compose.yml", "      - SECRET_KEY=${SECRET_KEY:-k9f2m4q8z1}", "k9f2m4q8z1"),
            Arguments.of("app.yml", "url: postgres://admin:s3cretPw@db:5432/app", "s3cretPw"),
            Arguments.of("a.py", "# password: hunter2", "hunter2"));
    }

    static Stream<Arguments> noise() {
        return Stream.of(
            Arguments.of("docker-compose.yml", "DB_URL: postgres://${POSTGRES_USER:-postgres}:${POSTGRES_PASSWORD}@postgres:5432/${POSTGRES_DB:-onlinekino}?sslmode=disable"),
            Arguments.of("docker-compose.yml", "RESEND_API_KEY: ${RESEND_API_KEY:?задайте RESEND_API_KEY в .env}"),
            Arguments.of("a.go", "password = req.body.password"),
            Arguments.of("a.go", "password := r.FormValue(\"password\")"),
            Arguments.of("a.go", "secret := os.Getenv(\"JWT_SECRET\")"),
            Arguments.of("a.go", "token = generateToken2()"),
            Arguments.of("a.go", "Password string `json:\"password\"`"),
            Arguments.of("a.go", "const TokenKey = \"token_key\""),
            Arguments.of("a.ts", "password: string;"),
            Arguments.of("a.ts", "password: userPassword,"),
            Arguments.of("a.ts", "password: \"Password is required\","),
            Arguments.of("a.py", "password_env = \"DB_PASSWORD\""),
            Arguments.of(".env", "JWT_TOKEN_TTL=86400"),
            Arguments.of(".env", "CACHE_KEY=user_1"),
            Arguments.of(".env", "API_KEY=your_api_key"),
            Arguments.of(".env", "PASSWORD_FILE=/run/secrets/db"),
            Arguments.of("app.yml", "password: ${DB_PASSWORD}"),
            Arguments.of("app.yml", "token_url: https://auth.local/token"),
            Arguments.of("app.yml", "url: postgres://user:${PASS}@db/app"));
    }

    @ParameterizedTest(name = "{0}: {1}")
    @MethodSource("secrets")
    void findsSecret(String file, String line, String expected) {
        List<String> values = detector.scanLine(line, "c1", file, 1).stream()
                .map(SecretDetector.Finding::value).toList();
        assertEquals(List.of(expected), values);
    }

    @ParameterizedTest(name = "{0}: {1}")
    @MethodSource("noise")
    void ignoresNoise(String file, String line) {
        assertTrue(detector.scanLine(line, "c1", file, 1).isEmpty());
    }

    @Test
    void knownFormatGivesSingleHighFinding() {
        String token = "ghp_" + "a1B2".repeat(9);
        var findings = detector.scanLine("token = \"" + token + "\"", "c1", "a.go", 1);
        assertEquals(1, findings.size());
        assertEquals(SecretDetector.Confidence.HIGH, findings.get(0).confidence());
    }
}
