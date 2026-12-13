package com.secrethunter.git_secret_hunter.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@Entity
@Table(name = "watch")
public class Watch {

    @Id
    @Column(name = "repo_id")
    private Long repoId;

    @Column(name = "commit_id")
    private String commitId;

    @Column(name = "is_detective", nullable = false)
    private Boolean isDetective;
}
