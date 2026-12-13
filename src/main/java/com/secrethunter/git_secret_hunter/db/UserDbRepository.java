package com.secrethunter.git_secret_hunter.db;

import com.secrethunter.git_secret_hunter.entity.User;
import java.util.Optional;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class UserDbRepository {

    private final JdbcTemplate jdbcTemplate;

    public UserDbRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public void upsertUser(Long telegramId, String githubToken, String githubName) {
        jdbcTemplate.update("""
                INSERT INTO users (telegram_id, github_token, github_name)
                VALUES (?, ?, ?)
                ON CONFLICT (telegram_id) DO UPDATE
                SET github_token = EXCLUDED.github_token,
                    github_name = EXCLUDED.github_name
                """, telegramId, githubToken, githubName);
    }

    public Optional<User> findByTelegramId(Long telegramId) {
        var list = jdbcTemplate.query(
                "SELECT telegram_id, github_token, github_name FROM users WHERE telegram_id = ?",
                (rs, rowNum) -> User.builder()
                        .telegramId(rs.getLong("telegram_id"))
                        .githubToken(rs.getString("github_token"))
                        .githubName(rs.getString("github_name"))
                        .build(),
                telegramId
        );
        return list.stream().findFirst();
    }
    public void updateGithubCredentials(Long telegramId, String githubToken, String githubName) {
        jdbcTemplate.update("""
                UPDATE users
                SET github_token = ?, github_name = ?
                WHERE telegram_id = ?
                """, githubToken, githubName, telegramId);
    }

    public void deleteByTelegramId(Long telegramId) {
        jdbcTemplate.update("DELETE FROM users WHERE telegram_id = ?", telegramId);
    }
}
