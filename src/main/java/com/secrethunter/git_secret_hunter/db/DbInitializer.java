package com.secrethunter.git_secret_hunter.db;

import org.springframework.boot.CommandLineRunner;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

@Component
public class DbInitializer implements CommandLineRunner {
    private final JdbcTemplate jdbcTemplate;

    public DbInitializer(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    @Override
    public void run(String... args) {
        init();
    }
    private void init() {
        jdbcTemplate.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    telegram_id BIGINT PRIMARY KEY,
                    github_token TEXT,
                    github_name VARCHAR(255)
                )
                """);

        jdbcTemplate.execute("""
                CREATE TABLE IF NOT EXISTS repositories (
                    id BIGSERIAL PRIMARY KEY,
                    name VARCHAR(255) NOT NULL,
                    user_id BIGINT NOT NULL REFERENCES users(telegram_id) ON DELETE CASCADE
                )
                """);

        jdbcTemplate.execute("""
                CREATE TABLE IF NOT EXISTS secrets (
                    id BIGSERIAL PRIMARY KEY,
                    repo_id BIGINT NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
                    commit_id VARCHAR(255) NOT NULL,
                    file_path TEXT NOT NULL,
                    secret_type VARCHAR(100) NOT NULL,
                    secret TEXT NOT NULL,
                    line INT,
                    lineText TEXT ,
                    confidence TEXT NOT NULL,
                    is_actual BOOLEAN NOT NULL DEFAULT TRUE
                )
                """);

        jdbcTemplate.execute("""
                CREATE TABLE IF NOT EXISTS watch (
                    repo_id BIGINT PRIMARY KEY REFERENCES repositories(id) ON DELETE CASCADE,
                    commit_id VARCHAR(255),
                    is_detective BOOLEAN NOT NULL DEFAULT FALSE
                )
                """);
        jdbcTemplate.execute("""
                CREATE INDEX IF NOT EXISTS idx_secrets_repo_id ON secrets(repo_id);
                """);
        jdbcTemplate.execute("""
                CREATE INDEX IF NOT EXISTS idx_secrets_commit_id ON secrets(commit_id);
                """);
        jdbcTemplate.execute("""
                CREATE INDEX IF NOT EXISTS idx_secrets_is_actual_id ON secrets(is_actual);
                """);
    }
}
