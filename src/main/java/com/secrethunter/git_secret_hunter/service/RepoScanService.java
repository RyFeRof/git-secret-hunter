package com.secrethunter.git_secret_hunter.service;

import com.secrethunter.git_secret_hunter.db.RepositoryDbRepository;
import com.secrethunter.git_secret_hunter.db.SecretDbRepository;
import com.secrethunter.git_secret_hunter.db.UserDbRepository;
import com.secrethunter.git_secret_hunter.db.WatchDbRepository;
import com.secrethunter.git_secret_hunter.entity.Repository;
import com.secrethunter.git_secret_hunter.entity.Secret;
import com.secrethunter.git_secret_hunter.entity.User;
import com.secrethunter.git_secret_hunter.entity.Watch;
import com.secrethunter.git_secret_hunter.scanner.GitRepositoryScanner;
import com.secrethunter.git_secret_hunter.scanner.SecretDetector;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import org.eclipse.jgit.api.Git;
import org.eclipse.jgit.api.LsRemoteCommand;
import org.eclipse.jgit.lib.Ref;
import org.eclipse.jgit.transport.UsernamePasswordCredentialsProvider;
import org.springframework.stereotype.Service;

@Service
public class RepoScanService {

    public record ScanSummary(
            String repoFullName,
            String latestCommitId,
            boolean scannedNewCommits,
            List<SecretDetector.Finding> findings
    ) {}

    private final UserDbRepository userDbRepository;
    private final RepositoryDbRepository repositoryDbRepository;
    private final WatchDbRepository watchDbRepository;
    private final SecretDbRepository secretDbRepository;
    private final GitRepositoryScanner repositoryScanner;

    public RepoScanService(
            UserDbRepository userDbRepository,
            RepositoryDbRepository repositoryDbRepository,
            WatchDbRepository watchDbRepository,
            SecretDbRepository secretDbRepository,
            GitRepositoryScanner repositoryScanner
    ) {
        this.userDbRepository = userDbRepository;
        this.repositoryDbRepository = repositoryDbRepository;
        this.watchDbRepository = watchDbRepository;
        this.secretDbRepository = secretDbRepository;
        this.repositoryScanner = repositoryScanner;
    }

    public void addToWatch(Long telegramId, String repoFullName) {
        String normalized = repoFullName.trim();
        Repository repo = getOrCreateRepository(telegramId, normalized);
        watchDbRepository.upsert(repo.getId(), null, true);
    }

    public ScanSummary scanRepository(Long telegramId, String repoFullName) {
        String normalized = repoFullName.trim();
        String repoUrl = "https://github.com/" + normalized + ".git";

        User user = userDbRepository.findByTelegramId(telegramId)
                .orElseThrow(() -> new IllegalStateException("Сначала отправь /start"));

        Repository repo = getOrCreateRepository(telegramId, normalized);
        Watch watch = watchDbRepository.findByRepoId(repo.getId()).orElse(null);
        String lastCommitId = watch != null ? watch.getCommitId() : null;

        String remoteHead = fetchRemoteHead(repoUrl, user.getGithubToken());
        if (lastCommitId != null && !lastCommitId.isBlank() && lastCommitId.equals(remoteHead)) {
            List<SecretDetector.Finding> stored = loadStoredFindings(repo.getId());
            return new ScanSummary(normalized, lastCommitId, false, stored);
        }

        GitRepositoryScanner.ScanResult result = repositoryScanner.scanRepository(
                repoUrl,
                user.getGithubToken(),
                lastCommitId
        );

        boolean scannedNewCommits = result.latestCommitId() != null
                && (lastCommitId == null || !result.latestCommitId().equals(lastCommitId));

        if (scannedNewCommits && !result.findings().isEmpty()) {
            List<SecretDetector.Finding> existing = loadStoredFindings(repo.getId());
            for (SecretDetector.Finding f : result.findings()) {
                boolean alreadySaved = existing.stream().anyMatch(e ->
                        Objects.equals(e.commitId(), f.commitId())
                                && Objects.equals(e.filePath(), f.filePath())
                                && Objects.equals(e.type(), f.type())
                                && Objects.equals(e.value(), f.value())
                                && e.lineNumber() == f.lineNumber()
                );
                if (alreadySaved) {
                    continue;
                }

                Secret entity = Secret.builder()
                        .repoId(repo.getId())
                        .commitId(f.commitId() != null ? f.commitId() : result.latestCommitId())
                        .filePath(f.filePath())
                        .secretType(f.type())
                        .secret(f.value())
                        .isActual(true)
                        .line(f.lineNumber())
                        .lineText(f.line())
                        .confidence(f.confidence().name())
                        .build();
                secretDbRepository.insert(entity);
            }
        }

        if (result.latestCommitId() != null) {
            watchDbRepository.upsert(
                    repo.getId(),
                    result.latestCommitId(),
                    watch != null ? watch.getIsDetective() : Boolean.TRUE
            );
        }

        List<SecretDetector.Finding> allFindings = loadStoredFindings(repo.getId());
        String effectiveCommit = result.latestCommitId() != null ? result.latestCommitId() : lastCommitId;
        return new ScanSummary(normalized, effectiveCommit, scannedNewCommits, allFindings);
    }

    private String fetchRemoteHead(String repoUrl, String githubToken) {
        try {
            LsRemoteCommand cmd = Git.lsRemoteRepository()
                    .setRemote(repoUrl)
                    .setHeads(true);
            if (githubToken != null && !githubToken.isBlank()) {
                cmd.setCredentialsProvider(
                        new UsernamePasswordCredentialsProvider("x-access-token", githubToken.trim())
                );
            }
            Map<String, Ref> refs = cmd.callAsMap();
            Ref head = refs.get("refs/heads/main");
            if (head == null) {
                head = refs.get("refs/heads/master");
            }
            if (head == null && !refs.isEmpty()) {
                head = refs.values().iterator().next();
            }
            return (head != null && head.getObjectId() != null) ? head.getObjectId().getName() : null;
        } catch (Exception e) {
            return null;
        }
    }

    private List<SecretDetector.Finding> loadStoredFindings(Long repoId) {
        Collection<Secret> rows = secretDbRepository.findAllByRepoId(repoId);
        return rows.stream()
                .map(s -> new SecretDetector.Finding(
                s.getCommitId(), s.getSecretType(), s.getSecret(), s.getFilePath(),
                s.getLine(),
                s.getConfidence() == null ? SecretDetector.Confidence.MEDIUM
                : SecretDetector.Confidence.valueOf(s.getConfidence()),
                s.getLineText()))
                .toList();
    }

    private Repository getOrCreateRepository(Long telegramId, String repoFullName) {
        return repositoryDbRepository.findAllByUserId(telegramId).stream()
                .filter(r -> repoFullName.equalsIgnoreCase(r.getName()))
                .findFirst()
                .orElseGet(() -> {
                    Long id = repositoryDbRepository.insert(repoFullName, telegramId);
                    return repositoryDbRepository.findById(id)
                            .orElseGet(() -> Repository.builder()
                                    .id(id)
                                    .name(repoFullName)
                                    .userId(telegramId)
                                    .build());
                });
    }
}
