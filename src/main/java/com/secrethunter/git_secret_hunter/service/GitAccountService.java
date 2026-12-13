package com.secrethunter.git_secret_hunter.service;

import com.secrethunter.git_secret_hunter.db.UserDbRepository;
import com.secrethunter.git_secret_hunter.entity.User;
import java.util.List;
import java.util.Optional;
import org.springframework.stereotype.Service;

@Service
public class GitAccountService {

    private final UserDbRepository userDbRepository;
    private final GitHubApiClient gitHubApiClient;

    public GitAccountService(UserDbRepository userDbRepository, GitHubApiClient gitHubApiClient) {
        this.userDbRepository = userDbRepository;
        this.gitHubApiClient = gitHubApiClient;
    }

    public void linkAccount(Long telegramId, String githubName, String githubToken) {
        String normalizedName = (githubName == null || githubName.isBlank()) ? null : githubName.trim();
        String normalizedToken = (githubToken == null || githubToken.isBlank()) ? null : githubToken.trim();
        userDbRepository.upsertUser(telegramId, normalizedToken, normalizedName);
    }

    public Optional<User> getUser(Long telegramId) {
        return userDbRepository.findByTelegramId(telegramId);
    }

    public List<String> getRepositoriesForUser(Long telegramId) {
        User user = userDbRepository.findByTelegramId(telegramId)
                .orElseThrow(() -> new IllegalStateException("Сначала отправь /start"));

        return gitHubApiClient.fetchUserRepositories(user.getGithubName(), user.getGithubToken());
    }
}
