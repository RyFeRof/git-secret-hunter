package com.secrethunter.git_secret_hunter.bot;

import com.secrethunter.git_secret_hunter.db.UserDbRepository;
import com.secrethunter.git_secret_hunter.scanner.SecretDetector;
import com.secrethunter.git_secret_hunter.scanner.SecretDetector.Confidence;
import com.secrethunter.git_secret_hunter.scanner.SecretDetector.Finding;
import com.secrethunter.git_secret_hunter.service.GitAccountService;
import com.secrethunter.git_secret_hunter.service.RepoScanService;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.springframework.stereotype.Component;
import org.telegram.telegrambots.meta.api.methods.AnswerCallbackQuery;
import org.telegram.telegrambots.meta.api.methods.send.SendMessage;
import org.telegram.telegrambots.meta.api.methods.updatingmessages.DeleteMessage;
import org.telegram.telegrambots.meta.api.methods.updatingmessages.EditMessageText;
import org.telegram.telegrambots.meta.api.objects.CallbackQuery;
import org.telegram.telegrambots.meta.api.objects.Update;
import org.telegram.telegrambots.meta.api.objects.replykeyboard.InlineKeyboardMarkup;
import org.telegram.telegrambots.meta.api.objects.replykeyboard.buttons.InlineKeyboardButton;
import org.telegram.telegrambots.meta.api.objects.replykeyboard.buttons.InlineKeyboardRow;
import org.telegram.telegrambots.meta.exceptions.TelegramApiException;
import org.telegram.telegrambots.meta.generics.TelegramClient;

@Component
public class BotCommandHandler {

    private static final int REPOS_PER_PAGE = 8;
    private static final int FINDINGS_PER_PAGE = 5;

    private final UserDbRepository userDbRepository;
    private final GitAccountService gitAccountService;
    private final RepoScanService repoScanService;

    private final Map<Long, Session> sessions = new ConcurrentHashMap<>();
    private final Set<Long> scanning = ConcurrentHashMap.newKeySet();
    private final ExecutorService scanPool = Executors.newFixedThreadPool(2);

    private static class Session {
        volatile boolean awaitingLogin;
        volatile List<String> repos = List.of();
        volatile String repo;
        volatile String scanTitle = "";
        volatile List<Finding> findings = List.of();
    }

    private record Screen(String text, InlineKeyboardMarkup keyboard) {}

    public BotCommandHandler(
            UserDbRepository userDbRepository,
            GitAccountService gitAccountService,
            RepoScanService repoScanService
    ) {
        this.userDbRepository = userDbRepository;
        this.gitAccountService = gitAccountService;
        this.repoScanService = repoScanService;
    }

    public void handle(Update update, TelegramClient client) {
        if (update.hasCallbackQuery()) {
            handleButton(update.getCallbackQuery(), client);
        } else if (update.hasMessage() && update.getMessage().hasText()) {
            handleText(update, client);
        }
    }

    private void handleText(Update update, TelegramClient client) {
        String text = update.getMessage().getText().trim();
        long chatId = update.getMessage().getChatId();
        long userId = update.getMessage().getFrom().getId();
        Session session = sessions.computeIfAbsent(userId, id -> new Session());

        if (text.equals("/start")) {
            userDbRepository.upsertUser(userId, null, null);
            session.awaitingLogin = false;
            send(client, chatId, mainMenu());
        } else if (session.awaitingLogin) {
            connect(client, chatId, userId, session, update.getMessage().getMessageId(), text);
        } else if (text.matches("[\\w.-]+/[\\w.-]+")) {
            session.repo = text;
            send(client, chatId, repoMenu(text));
        } else {
            send(client, chatId, mainMenu());
        }
    }

    private void connect(TelegramClient client, long chatId, long userId,
                         Session session, int messageId, String text) {
        String[] parts = text.split("\\s+", 2);
        String token = parts.length == 2 ? parts[1].trim() : null;

        if (token != null) {
            execute(client, DeleteMessage.builder()
                    .chatId(String.valueOf(chatId))
                    .messageId(messageId)
                    .build());
        }

        try {
            gitAccountService.linkAccount(userId, parts[0], token);
            session.awaitingLogin = false;
            session.repos = List.of();
            send(client, chatId, new Screen(
                    "✅ Аккаунт <b>" + escape(parts[0]) + "</b> привязан.",
                    keyboard(row(button("📁 Мои репозитории", "repos:0")),
                            row(button("🏠 Меню", "menu")))));
        } catch (Exception e) {
            send(client, chatId, error("Не получилось привязать аккаунт", e));
        }
    }

    private void handleButton(CallbackQuery query, TelegramClient client) {
        execute(client, AnswerCallbackQuery.builder().callbackQueryId(query.getId()).build());

        long chatId = query.getMessage().getChatId();
        int messageId = query.getMessage().getMessageId();
        long userId = query.getFrom().getId();
        Session session = sessions.computeIfAbsent(userId, id -> new Session());
        session.awaitingLogin = false;

        String[] data = query.getData().split(":", 2);
        int number = data.length == 2 ? Integer.parseInt(data[1]) : 0;

        Screen screen = switch (data[0]) {
            case "connect" -> {
                session.awaitingLogin = true;
                yield new Screen("""
                        Пришли одним сообщением логин GitHub.
                        Для приватных репозиториев добавь токен через пробел:
                        <code>login token</code>""",
                        keyboard(row(button("✖️ Отмена", "menu"))));
            }
            case "help" -> help();
            case "repos" -> repoList(userId, session, number);
            case "repo" -> {
                if (number >= session.repos.size()) {
                    yield mainMenu();
                }
                session.repo = session.repos.get(number);
                yield repoMenu(session.repo);
            }
            case "watch" -> watch(userId, session);
            case "scan" -> startScan(client, chatId, messageId, userId, session);
            case "page" -> findingsPage(session, number, false);
            case "low" -> findingsPage(session, number, true);
            default -> mainMenu();
        };

        if (screen != null) {
            edit(client, chatId, messageId, screen);
        }
    }

    private Screen mainMenu() {
        return new Screen("""
                🕵️ <b>GitSecretHunter</b>
                Ищу пароли, токены и ключи в твоих репозиториях.""",
                keyboard(
                        row(button("📁 Мои репозитории", "repos:0")),
                        row(button("🔗 Подключить GitHub", "connect"), button("❓ Помощь", "help"))));
    }

    private Screen help() {
        return new Screen("""
                <b>Как пользоваться</b>
1. Подключи GitHub.
2. Выбери репозиторий.
3. Нажми «Сканировать».

                Чужой репозиторий: пришли его как <code>owner/repo</code>.

                🔴 точный формат ключа
                🟡 вероятный секрет
                ⚪ сомнительное (скрыто, открывается кнопкой)""",
                keyboard(row(button("🏠 Меню", "menu"))));
    }

    private Screen repoList(long userId, Session session, int page) {
        try {
            if (session.repos.isEmpty() || page == 0) {
                session.repos = List.copyOf(gitAccountService.getRepositoriesForUser(userId));
            }
        } catch (Exception e) {
            return error("Не удалось получить репозитории", e);
        }
        List<String> repos = session.repos;
        if (repos.isEmpty()) {
            return new Screen("Репозиториев не найдено.",
                    keyboard(row(button("🏠 Меню", "menu"))));
        }

        List<InlineKeyboardRow> rows = new ArrayList<>();
        int from = page * REPOS_PER_PAGE;
        for (int i = from; i < Math.min(from + REPOS_PER_PAGE, repos.size()); i++) {
            rows.add(row(button(repos.get(i), "repo:" + i)));
        }
        addPager(rows, "repos", page, pages(repos.size(), REPOS_PER_PAGE));
        rows.add(row(button("🏠 Меню", "menu")));
        return new Screen("📁 <b>Выбери репозиторий</b>",
                InlineKeyboardMarkup.builder().keyboard(rows).build());
    }

    private Screen repoMenu(String repo) {
        return new Screen("📦 <b>" + escape(repo) + "</b>",
                keyboard(
                        row(button("🔍 Сканировать", "scan")),
                        row(button("👁 Следить", "watch")),
                        row(button("⬅️ К списку", "repos:0"), button("🏠 Меню", "menu"))));
    }

    private Screen watch(long userId, Session session) {
        if (session.repo == null) {
            return mainMenu();
        }
        try {
            repoScanService.addToWatch(userId, session.repo);
            return new Screen("👁 <b>" + escape(session.repo) + "</b> поставлен на контроль.",
                    repoMenu(session.repo).keyboard());
        } catch (Exception e) {
            return error("Не удалось поставить на контроль", e);
        }
    }

    private Screen startScan(TelegramClient client, long chatId, int messageId,
                             long userId, Session session) {
        String repo = session.repo;
        if (repo == null) {
            return mainMenu();
        }
        if (!scanning.add(userId)) {
            return null;
        }
        edit(client, chatId, messageId,
                new Screen("⏳ Сканирую <b>" + escape(repo) + "</b>...", null));

        scanPool.submit(() -> {
            try {
                RepoScanService.ScanSummary summary = repoScanService.scanRepository(userId, repo);
                session.findings = prepare(summary.findings());
                session.repo = summary.repoFullName();
                session.scanTitle = "📦 <b>" + escape(summary.repoFullName()) + "</b> @ <code>"
                        + shortHash(summary.latestCommitId()) + "</code>\n"
                        + (summary.scannedNewCommits()
                                ? "Просканированы новые коммиты."
                                : "Новых коммитов нет, показываю сохранённое.");
                edit(client, chatId, messageId, findingsPage(session, 0, false));
            } catch (Exception e) {
                edit(client, chatId, messageId, error("Ошибка сканирования", e));
            } finally {
                scanning.remove(userId);
            }
        });
        return null;
    }

    private List<Finding> prepare(List<Finding> findings) {
        Map<String, Finding> unique = new LinkedHashMap<>();
        for (Finding f : findings) {
            unique.putIfAbsent(f.filePath() + "\n" + f.value(), f);
        }
        return unique.values().stream()
                .sorted(Comparator.comparing(BotCommandHandler::confidence)
                        .thenComparing(Finding::filePath)
                        .thenComparingInt(Finding::lineNumber))
                .toList();
    }

    private Screen findingsPage(Session session, int page, boolean low) {
        if (session.repo == null) {
            return mainMenu();
        }
        List<Finding> shown = session.findings.stream()
                .filter(f -> (confidence(f) == Confidence.LOW) == low)
                .toList();
        long high = session.findings.stream().filter(f -> confidence(f) == Confidence.HIGH).count();
        long medium = session.findings.stream().filter(f -> confidence(f) == Confidence.MEDIUM).count();
        long weak = session.findings.size() - high - medium;

        StringBuilder text = new StringBuilder(session.scanTitle)
                .append("\n\n🔴 ").append(high)
                .append("   🟡 ").append(medium)
                .append("   ⚪ ").append(weak).append('\n');

        if (shown.isEmpty()) {
            text.append(low ? "\nСомнительных нет." : "\n✅ Явных секретов не найдено.");
        }

        int from = page * FINDINGS_PER_PAGE;
        for (int i = from; i < Math.min(from + FINDINGS_PER_PAGE, shown.size()); i++) {
            text.append('\n').append(card(i + 1, session.repo, shown.get(i)));
        }

        List<InlineKeyboardRow> rows = new ArrayList<>();
        addPager(rows, low ? "low" : "page", page, pages(shown.size(), FINDINGS_PER_PAGE));
        if (low) {
            rows.add(row(button("⬅️ К основным", "page:0")));
        } else if (weak > 0) {
            rows.add(row(button("⚪ Сомнительные (" + weak + ")", "low:0")));
        }
        rows.add(row(button("🔄 Ещё раз", "scan"), button("🏠 Меню", "menu")));
        return new Screen(text.toString(), InlineKeyboardMarkup.builder().keyboard(rows).build());
    }

    private String card(int number, String repo, Finding f) {
        String icon = switch (confidence(f)) {
            case HIGH -> "🔴";
            case MEDIUM -> "🟡";
            case LOW -> "⚪";
        };
        String path = f.filePath().length() > 120
                ? "..." + f.filePath().substring(f.filePath().length() - 120)
                : f.filePath();
        String url = "https://github.com/" + repo + "/blob/" + f.commitId() + "/"
                + f.filePath().replace("%", "%25").replace(" ", "%20").replace("#", "%23")
                + "#L" + f.lineNumber();

        return """
                %s <b>%d. %s</b>
                Файл: %s
                Коммит: <code>%s</code>
                Строка: <a href="%s">%d</a>
                <blockquote>%s</blockquote>
                """.formatted(icon, number, escape(f.type()), escape(path),
                shortHash(f.commitId()), escape(url), f.lineNumber(), highlight(f));
    }

    private static String highlight(Finding f) {
        String value = f.value();
        String line = f.line() == null ? value : f.line().strip();
        int start = line.indexOf(value);
        if (start < 0) {
            line = value;
            start = 0;
        }
        int end = start + value.length();
        int from = Math.max(0, start - 80);
        int to = Math.min(line.length(), end + 80);
        String secret = value.length() > 300 ? value.substring(0, 300) + "..." : value;

        return (from > 0 ? "..." : "")
                + escape(line.substring(from, start))
                + "<b><u>" + escape(secret) + "</u></b>"
                + escape(line.substring(end, to))
                + (to < line.length() ? "..." : "");
    }

    private static Confidence confidence(Finding f) {
        return f.confidence() == null ? Confidence.MEDIUM : f.confidence();
    }

    private Screen error(String title, Exception e) {
        return new Screen("⚠️ " + title + ": " + escape(String.valueOf(e.getMessage())),
                keyboard(row(button("🏠 Меню", "menu"))));
    }

    private static String escape(String s) {
        return s.replace("&", "&amp;").replace("<", "&lt;")
                .replace(">", "&gt;").replace("\"", "&quot;");
    }

    private static String shortHash(String hash) {
        if (hash == null || hash.isBlank()) return "-";
        return hash.length() > 7 ? hash.substring(0, 7) : hash;
    }

    private static int pages(int total, int perPage) {
        return (total + perPage - 1) / perPage;
    }

    private static void addPager(List<InlineKeyboardRow> rows, String action, int page, int pages) {
        if (pages < 2) {
            return;
        }
        InlineKeyboardRow row = new InlineKeyboardRow();
        if (page > 0) {
            row.add(button("◀️", action + ":" + (page - 1)));
        }
        if (page < pages - 1) {
            row.add(button("▶️ " + (page + 2) + "/" + pages, action + ":" + (page + 1)));
        }
        rows.add(row);
    }

    private static InlineKeyboardButton button(String text, String data) {
        return InlineKeyboardButton.builder().text(text).callbackData(data).build();
    }

    private static InlineKeyboardRow row(InlineKeyboardButton... buttons) {
        return new InlineKeyboardRow(buttons);
    }

    private static InlineKeyboardMarkup keyboard(InlineKeyboardRow... rows) {
        return InlineKeyboardMarkup.builder().keyboard(List.of(rows)).build();
    }

    private void send(TelegramClient client, long chatId, Screen screen) {
        execute(client, SendMessage.builder()
                .chatId(String.valueOf(chatId))
                .text(screen.text())
                .parseMode("HTML")
                .replyMarkup(screen.keyboard())
                .build());
    }

    private void edit(TelegramClient client, long chatId, int messageId, Screen screen) {
        execute(client, EditMessageText.builder()
                .chatId(String.valueOf(chatId))
                .messageId(messageId)
                .text(screen.text())
                .parseMode("HTML")
                .replyMarkup(screen.keyboard())
                .build());
    }

    private <T extends java.io.Serializable> void execute(
            TelegramClient client,
            org.telegram.telegrambots.meta.api.methods.botapimethods.BotApiMethod<T> method) {
        try {
            client.execute(method);
        } catch (TelegramApiException e) {
            System.err.println("Telegram: " + e.getMessage());
        }
    }
}
