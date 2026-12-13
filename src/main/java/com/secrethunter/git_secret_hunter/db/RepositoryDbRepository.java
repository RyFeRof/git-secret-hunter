package com.secrethunter.git_secret_hunter.db;

import com.secrethunter.git_secret_hunter.entity.Repository;
import java.util.List;
import java.util.Optional;
import org.springframework.jdbc.core.JdbcTemplate;

@org.springframework.stereotype.Repository
public class RepositoryDbRepository {

    private final JdbcTemplate jdbcTemplate;

    public RepositoryDbRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public Long insert(String name, Long userId) {
        return jdbcTemplate.queryForObject("""
                INSERT INTO repositories (name, user_id)
                VALUES (?, ?)
                RETURNING id
                """, Long.class, name, userId);
    }

    public List<Repository> findAllByUserId(Long userId) {
        return jdbcTemplate.query(
                "SELECT id, name, user_id FROM repositories WHERE user_id = ? ORDER BY id DESC",
                (rs, rowNum) -> Repository.builder()
                        .id(rs.getLong("id"))
                        .name(rs.getString("name"))
                        .userId(rs.getLong("user_id"))
                        .build(),
                userId
        );
    }

    public Optional<Repository> findById(Long id) {
        var rows = jdbcTemplate.query(
                "SELECT id, name, user_id FROM repositories WHERE id = ?",
                (rs, rowNum) -> Repository.builder()
                        .id(rs.getLong("id"))
                        .name(rs.getString("name"))
                        .userId(rs.getLong("user_id"))
                        .build(),
                id
        );
        return rows.stream().findFirst();
    }

    public void deleteById(Long id) {
        jdbcTemplate.update("DELETE FROM repositories WHERE id = ?", id);
    }
}
