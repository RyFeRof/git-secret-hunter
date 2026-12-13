package com.secrethunter.git_secret_hunter.db;

import com.secrethunter.git_secret_hunter.entity.Watch;
import java.util.List;
import java.util.Optional;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class WatchDbRepository {

    private final JdbcTemplate jdbcTemplate;

    public WatchDbRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public void upsert(Long repoId, String commitId, Boolean isDetective) {
        jdbcTemplate.update("""
                INSERT INTO watch (repo_id, commit_id, is_detective)
                VALUES (?, ?, ?)
                ON CONFLICT (repo_id) DO UPDATE
                SET commit_id = EXCLUDED.commit_id,
                    is_detective = EXCLUDED.is_detective
                """, repoId, commitId, isDetective != null ? isDetective : Boolean.FALSE);
    }

    public Optional<Watch> findByRepoId(Long repoId) {
        var rows = jdbcTemplate.query(
                "SELECT repo_id, commit_id, is_detective FROM watch WHERE repo_id = ?",
                (rs, rowNum) -> Watch.builder()
                        .repoId(rs.getLong("repo_id"))
                        .commitId(rs.getString("commit_id"))
                        .isDetective(rs.getBoolean("is_detective"))
                        .build(),
                repoId
        );
        return rows.stream().findFirst();
    }

    public void updateCommitId(Long repoId, String commitId) {
        jdbcTemplate.update(
                "UPDATE watch SET commit_id = ? WHERE repo_id = ?",
                commitId, repoId
        );
    }

    public void updateDetectiveMode(Long repoId, boolean isDetective) {
        jdbcTemplate.update(
                "UPDATE watch SET is_detective = ? WHERE repo_id = ?",
                isDetective, repoId
        );
    }

    public List<Watch> findAll() {
        return jdbcTemplate.query(
                "SELECT repo_id, commit_id, is_detective FROM watch",
                (rs, rowNum) -> Watch.builder()
                        .repoId(rs.getLong("repo_id"))
                        .commitId(rs.getString("commit_id"))
                        .isDetective(rs.getBoolean("is_detective"))
                        .build()
        );
    }
}
