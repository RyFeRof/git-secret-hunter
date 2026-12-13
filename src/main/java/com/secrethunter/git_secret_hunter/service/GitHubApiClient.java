package com.secrethunter.git_secret_hunter.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import org.springframework.stereotype.Component;

@Component
public class GitHubApiClient {

    private final HttpClient httpClient = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(10))
            .build();
    private final ObjectMapper objectMapper = new ObjectMapper();

    public List<String> fetchUserRepositories(String githubName, String githubToken) {
        String url;
        if (githubToken != null && !githubToken.isBlank()) {
            url = "https://api.github.com/user/repos?per_page=50&sort=updated";
        } else if (githubName != null && !githubName.isBlank()) {
            url = "https://api.github.com/users/" + githubName.trim() + "/repos?per_page=50&sort=updated";
        } else {
            throw new IllegalStateException("GitHub-аккаунт не привязан");
        }

        HttpRequest.Builder requestBuilder = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .timeout(Duration.ofSeconds(15))
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28")
                .GET();

        if (githubToken != null && !githubToken.isBlank()) {
            requestBuilder.header("Authorization", "Bearer " + githubToken.trim());
        }

        try {
            HttpResponse<String> response = httpClient.send(
                    requestBuilder.build(),
                    HttpResponse.BodyHandlers.ofString()
            );

            if (response.statusCode() < 200 || response.statusCode() >= 300) {
                throw new RuntimeException("GitHub API вернул статус " + response.statusCode() + ": " + response.body());
            }

            JsonNode root = objectMapper.readTree(response.body());
            List<String> repos = new ArrayList<>();
            if (root.isArray()) {
                for (JsonNode node : root) {
                    String fullName = node.path("full_name").asText(null);
                    if (fullName != null) {
                        repos.add(fullName);
                    }
                }
            }
            return repos;
        } catch (IOException e) {
            throw new RuntimeException("Ошибка сети при запросе к GitHub API", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new RuntimeException("Запрос к GitHub API был прерван", e);
        }
    }
}
