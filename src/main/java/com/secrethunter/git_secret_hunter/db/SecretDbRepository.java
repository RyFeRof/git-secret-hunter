package com.secrethunter.git_secret_hunter.db;

import com.secrethunter.git_secret_hunter.entity.Secret;
import java.util.List;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class SecretDbRepository {

    private static final String SELECT = """
            SELECT id, repo_id, commit_id, file_path, secret_type, secret, line,
                   lineText, confidence, is_actual
            FROM secrets
            """;

    private final JdbcTemplate jdbcTemplate;

    public SecretDbRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public Long insert(Secret s) {
        return jdbcTemplate.queryForObject("""
                INSERT INTO secrets (
                    repo_id, commit_id, file_path, secret_type, secret, line,
                    lineText, confidence, is_actual
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                RETURNING id
                """,
                Long.class,
                s.getRepoId(),
                s.getCommitId(),
                s.getFilePath(),
                s.getSecretType(),
                s.getSecret(),
                s.getLine(),
                s.getLineText(),
                s.getConfidence(),
                s.getIsActual() != null ? s.getIsActual() : Boolean.TRUE
        );
    }

    public List<Secret> findAllByRepoId(Long repoId) {
        return jdbcTemplate.query(SELECT + "WHERE repo_id = ? ORDER BY id DESC",
                (rs, rowNum) -> mapSecret(rs),
                repoId
        );
    }

    public List<Secret> findActualByRepoId(Long repoId) {
        return jdbcTemplate.query(SELECT + "WHERE repo_id = ? AND is_actual = TRUE ORDER BY id DESC",
                (rs, rowNum) -> mapSecret(rs),
                repoId
        );
    }

    public void markNotActualById(Long secretId) {
        jdbcTemplate.update(
                "UPDATE secrets SET is_actual = FALSE WHERE id = ?",
                secretId
        );
    }

    public void markNotActualByRepoAndFile(Long repoId, String filePath) {
        jdbcTemplate.update(
                "UPDATE secrets SET is_actual = FALSE WHERE repo_id = ? AND file_path = ?",
                repoId, filePath
        );
    }

    public void deleteAllByRepoId(Long repoId) {
        jdbcTemplate.update("DELETE FROM secrets WHERE repo_id = ?", repoId);
    }

    private Secret mapSecret(java.sql.ResultSet rs) throws java.sql.SQLException {
        int lineNum = rs.getInt("line");
        Integer lineNumberObj = rs.wasNull() ? null : lineNum;

        return Secret.builder()
                .id(rs.getLong("id"))
                .repoId(rs.getLong("repo_id"))
                .commitId(rs.getString("commit_id"))
                .filePath(rs.getString("file_path"))
                .secretType(rs.getString("secret_type"))
                .secret(rs.getString("secret"))
                .line(lineNumberObj)
                .lineText(rs.getString("lineText"))
                .confidence(rs.getString("confidence"))
                .isActual(rs.getBoolean("is_actual"))
                .build();
    }
}
