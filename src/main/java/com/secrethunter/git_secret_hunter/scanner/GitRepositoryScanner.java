package com.secrethunter.git_secret_hunter.scanner;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import org.eclipse.jgit.api.CloneCommand;
import org.eclipse.jgit.api.Git;
import org.eclipse.jgit.diff.DiffEntry;
import org.eclipse.jgit.diff.DiffFormatter;
import org.eclipse.jgit.lib.ObjectId;
import org.eclipse.jgit.lib.Repository;
import org.eclipse.jgit.revwalk.RevCommit;
import org.eclipse.jgit.revwalk.RevWalk;
import org.eclipse.jgit.transport.UsernamePasswordCredentialsProvider;
import org.eclipse.jgit.util.io.DisabledOutputStream;
import org.springframework.stereotype.Service;

@Service
public class GitRepositoryScanner {

    public record ScanResult(String latestCommitId, List<SecretDetector.Finding> findings) {}

    private final SecretDetector secretDetector;

    public GitRepositoryScanner(SecretDetector secretDetector) {
        this.secretDetector = secretDetector;
    }

    public ScanResult scanRepository(String repoUrl, String githubToken, String lastCommitId) {
        File tempDir = null;
        try {
            tempDir = Files.createTempDirectory("git-secret-hunter-").toFile();

            CloneCommand cloneCommand = Git.cloneRepository()
                    .setURI(repoUrl)
                    .setDirectory(tempDir);

            if (githubToken != null && !githubToken.isBlank()) {
                cloneCommand.setCredentialsProvider(
                        new UsernamePasswordCredentialsProvider("x-access-token", githubToken.trim())
                );
            }

            try (Git git = cloneCommand.call()) {
                Repository repository = git.getRepository();
                ObjectId headId = repository.resolve("HEAD");
                if (headId == null) {
                    return new ScanResult(lastCommitId, List.of());
                }

                List<RevCommit> commitsToScan = new ArrayList<>();
                try (RevWalk revWalk = new RevWalk(repository)) {
                    revWalk.markStart(revWalk.parseCommit(headId));
                    if (lastCommitId != null && !lastCommitId.isBlank()) {
                        ObjectId stopId = repository.resolve(lastCommitId.trim());
                        if (stopId != null) {
                            revWalk.markUninteresting(revWalk.parseCommit(stopId));
                        }
                    }
                    for (RevCommit commit : revWalk) {
                        commitsToScan.add(commit);
                    }
                }

                Collections.reverse(commitsToScan);

                List<SecretDetector.Finding> allFindings = new ArrayList<>();
                for (RevCommit commit : commitsToScan) {
                    allFindings.addAll(scanCommitDiff(repository, commit));
                }

                return new ScanResult(headId.getName(), allFindings);
            }
        } catch (Exception e) {
            throw new RuntimeException("Ошибка при сканировании репозитория " + repoUrl, e);
        } finally {
            deleteRecursively(tempDir);
        }
    }

    private List<SecretDetector.Finding> scanCommitDiff(Repository repository, RevCommit commit) {
        List<SecretDetector.Finding> findings = new ArrayList<>();
        try (ByteArrayOutputStream out = new ByteArrayOutputStream();
             DiffFormatter diffFormatter = new DiffFormatter(out)) {
            diffFormatter.setRepository(repository);
            diffFormatter.setDetectRenames(true);

            ObjectId parentId = commit.getParentCount() > 0 ? commit.getParent(0).getId() : null;
            List<DiffEntry> diffs = parentId != null
                    ? diffFormatter.scan(parentId, commit.getId())
                    : diffFormatter.scan(null, commit.getId());

            for (DiffEntry entry : diffs) {
                if (entry.getChangeType() == DiffEntry.ChangeType.DELETE) {
                    continue;
                }
                out.reset();
                diffFormatter.format(entry);
                String diffText = out.toString(StandardCharsets.UTF_8);
                String filePath = entry.getNewPath();

                int lineNumber = 0;
                for (String rawLine : diffText.split("\\R")) {
                    if (rawLine.startsWith("@@")) {

                        lineNumber = parseNewStartLine(rawLine);
                        continue;
                    }
                    if (rawLine.startsWith("+") && !rawLine.startsWith("+++")) {
                        String addedCode = rawLine.substring(1);
                       findings.addAll(secretDetector.scanLine(addedCode, commit.getName(), filePath, lineNumber));
                        lineNumber++;
                    } else if (!rawLine.startsWith("-")) {
                        lineNumber++;
                    }
                }
            }
        } catch (Exception e) {
            throw new RuntimeException("Ошибка анализа коммита " + commit.getName(), e);
        }
        return findings;
    }

    private int parseNewStartLine(String hunkHeader) {

        int plusIdx = hunkHeader.indexOf('+');
        if (plusIdx == -1) return 1;
        int start = plusIdx + 1;
        int end = start;
        while (end < hunkHeader.length() && Character.isDigit(hunkHeader.charAt(end))) {
            end++;
        }
        try {
            return Integer.parseInt(hunkHeader.substring(start, end));
        } catch (NumberFormatException e) {
            return 1;
        }
    }

    private void deleteRecursively(File root) {
        if (root == null || !root.exists()) return;
        try (var walk = Files.walk(root.toPath())) {
            walk.sorted(Comparator.reverseOrder())
                    .map(java.nio.file.Path::toFile)
                    .forEach(File::delete);
        } catch (Exception ignored) {
        }
    }
}
