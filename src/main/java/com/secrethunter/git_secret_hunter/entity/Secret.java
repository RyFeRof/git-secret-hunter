package com.secrethunter.git_secret_hunter.entity;

import jakarta.persistence.*;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@Entity
@Table(name = "secrets")
public class Secret {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "repo_id", nullable = false)
    private Long repoId;

    @Column(name = "commit_id", nullable = false)
    private String commitId;

    @Column(name = "file_path", nullable = false)
    private String filePath;

    @Column(name = "secret_type", nullable = false)
    private String secretType;

    @Column(name = "secret", nullable = false)
    private String secret;

    @Column(name = "line")
    private Integer line;

    @Column(name = "is_actual", nullable = false)
    private Boolean isActual;

    @Column(name = "lineText", nullable = false)
    private String lineText;

    @Column(name = "confidence", nullable = false)
    private String confidence;

}
