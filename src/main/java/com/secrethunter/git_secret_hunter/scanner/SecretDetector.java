package com.secrethunter.git_secret_hunter.scanner;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.springframework.stereotype.Component;

@Component
public class SecretDetector {

    public enum Confidence { HIGH, MEDIUM, LOW }

    public record Finding(String commitId, String type, String value,
                          String filePath, int lineNumber, Confidence confidence,
                          String line) {

        public Finding(String commitId, String type, String value,
                       String filePath, int lineNumber, Confidence confidence) {
            this(commitId, type, value, filePath, lineNumber, confidence, null);
        }
    }

    private enum FileKind { CODE, CONFIG }

    private record FormatRule(String type, Pattern pattern) {
        static FormatRule of(String type, String regex) {
            return new FormatRule(type, Pattern.compile(regex));
        }
    }

    private static final int MAX_LINE = 4000;

    private static final List<FormatRule> FORMATS = List.of(
            FormatRule.of("JWT Token", "\\beyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}"),
            FormatRule.of("GitHub Token", "\\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82})\\b"),
            FormatRule.of("AWS Access Key", "\\b(?:AKIA|ASIA)[0-9A-Z]{16}\\b"),
            FormatRule.of("Telegram Bot Token", "\\b[0-9]{8,10}:[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])"),
            FormatRule.of("OpenAI / Stripe Key",
                    "\\b(?:sk-(?:proj-)?[A-Za-z0-9_-]{20,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,})"),
            FormatRule.of("Google API Key", "\\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])"),
            FormatRule.of("Slack Token", "\\bxox[baprs]-[0-9A-Za-z-]{10,}"),
            FormatRule.of("Private Key", "-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|PGP|ENCRYPTED) )?PRIVATE KEY(?: BLOCK)?-----")
    );

    private static final Pattern URL_PASSWORD = Pattern.compile(
            "\\b[a-z][a-z0-9+.-]{1,20}://[^\\s/:@\"']*:([^\\s/@\"']{3,200})@");

    private static final Pattern INTERPOLATION = Pattern.compile("\\$\\{[^}]*\\}");

    private static final Pattern ENV_DEFAULT = Pattern.compile(
            "\\$\\{([A-Za-z_][A-Za-z0-9_]*):?-([^}\\r\\n]{1,200})\\}");

    private static final Pattern ASSIGNMENT = Pattern.compile(
            "(?<![A-Za-z0-9_.-])([A-Za-z_][A-Za-z0-9_.-]{0,80})[\"']?\\]?"
            + "(?:\\s*:\\s*(?:string|str|String)(?=\\s*=)|\\s+(?:string|String)(?=\\s*=))?"
            + "\\s*(?::=|===|!==|==|!=|=>|=|:(?![-?+]))\\s*"
            + "(?=\"((?:\\\\.|[^\"\\\\]){0,500}+)\""
            + "|'((?:\\\\.|[^'\\\\]){0,500}+)'"
            + "|`([^`]{0,500}+)`"
            + "|([^\\s\"'`{\\[(=][^\\s\"'`]{0,500}))"
    );

    private static final Pattern WORD_BOUNDARY =
            Pattern.compile("[_.\\-]+|(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])");

    private static final Set<String> KEY_SUFFIXES =
            Set.of("prod", "dev", "test", "stage", "base", "value", "str");

    private static final Set<String> KEY_QUALIFIERS =
            Set.of("api", "secret", "private", "access", "auth", "signing", "encryption");

    private static final Set<String> CODE_EXTENSIONS = Set.of(
            "go", "java", "kt", "js", "jsx", "ts", "tsx", "py", "rb", "php",
            "cs", "c", "cpp", "h", "rs", "swift", "scala", "json");

    private static final Set<String> TYPE_NAMES = Set.of(
            "string", "str", "int", "int64", "bool", "boolean", "any", "unknown",
            "object", "number", "bytes", "error", "nil", "null", "none", "undefined",
            "true", "false");

    private static final Set<String> PLACEHOLDERS = Set.of(
            "example", "sample", "dummy", "placeholder", "todo", "fixme", "empty", "n/a");

    private static final Set<String> WEAK_VALUES = Set.of(
            "password", "passwd", "secret", "token", "admin", "root", "postgres",
            "mysql", "redis", "guest", "test", "qwerty", "123456", "12345678",
            "password123");

    private static final Pattern TEMPLATE = Pattern.compile(
            "(?i)^(?:\\$.*|\\{\\{.*|<.*>|%[sdv].*|\\*+|x{3,}|\\.{3,}|your[_-].*"
            + "|.*(?:change[_-]?me|replace[_-]?me|placeholder).*)$");

    private static final Pattern ENV_VAR_NAME = Pattern.compile("[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+");
    private static final Pattern PATH_OR_URL = Pattern.compile("(?:\\.{0,2}/[\\w.-]*(?:/.*)?|https?://[^@]*)");
    private static final Pattern CALL = Pattern.compile("^[A-Za-z_][\\w.]*\\(.*");

    public List<Finding> scanLine(String line, String commitId, String filePath, int lineNumber) {
        if (line == null || line.isBlank() || line.length() > MAX_LINE) {
            return List.of();
        }

        Map<String, Finding> found = new LinkedHashMap<>();
        Context ctx = new Context(commitId, filePath, lineNumber, line, found);

        for (FormatRule rule : FORMATS) {
            Matcher m = rule.pattern().matcher(line);
            while (m.find()) {
                ctx.add(rule.type(), m.group(), Confidence.HIGH);
            }
        }

        Matcher url = URL_PASSWORD.matcher(INTERPOLATION.matcher(line).replaceAll("\\$VAR"));
        while (url.find()) {
            String value = url.group(1);
            if (!isTemplate(value)) {
                ctx.add("URL Password", value, grade(value));
            }
        }

        Matcher env = ENV_DEFAULT.matcher(line);
        while (env.find()) {
            String value = env.group(2).trim();
            if (isSensitiveKey(env.group(1)) && !isNoise(env.group(1), value)) {
                ctx.add("Env Default Secret", value, grade(value));
            }
        }

        scanAssignments(line, kindOf(filePath), ctx);
        return new ArrayList<>(found.values());
    }

    private void scanAssignments(String line, FileKind kind, Context ctx) {
        boolean comment = isComment(line);
        Matcher m = ASSIGNMENT.matcher(line);
        while (m.find()) {
            String key = m.group(1);
            if (!isSensitiveKey(key)) {
                continue;
            }
            String value = firstNonNull(m.group(2), m.group(3), m.group(4));
            if (value == null) {
                if (kind == FileKind.CODE && !comment) {
                    continue;
                }
                value = m.group(5).replaceAll("[,;)\\]}]+$", "");
                if (CALL.matcher(value).matches()) {
                    continue;
                }
            }
            if (!isNoise(key, value)) {
                ctx.add("Hardcoded Secret", value, comment ? Confidence.LOW : grade(value));
            }
        }
    }

    private boolean isSensitiveKey(String key) {
        String[] words = WORD_BOUNDARY.split(key);
        int last = words.length - 1;
        while (last > 0) {
            String w = words[last].toLowerCase(Locale.ROOT);
            if (!KEY_SUFFIXES.contains(w) && !w.matches("\\d+")) {
                break;
            }
            last--;
        }
        if (last < 0) {
            return false;
        }
        String word = words[last].toLowerCase(Locale.ROOT);
        if (word.endsWith("password") || word.endsWith("passwd") || word.endsWith("pwd")
                || word.endsWith("secret") || word.endsWith("token") || word.endsWith("apikey")
                || word.equals("secretkey") || word.equals("privatekey")) {
            return true;
        }
        return word.equals("key") && last > 0
                && KEY_QUALIFIERS.contains(words[last - 1].toLowerCase(Locale.ROOT));
    }

    private boolean isNoise(String key, String value) {
        String lower = value.toLowerCase(Locale.ROOT);
        return value.length() < 4
                || value.chars().anyMatch(Character::isWhitespace)
                || value.chars().distinct().count() < 3
                || TYPE_NAMES.contains(lower)
                || PLACEHOLDERS.contains(lower)
                || isTemplate(value)
                || ENV_VAR_NAME.matcher(value).matches()
                || PATH_OR_URL.matcher(value).matches()
                || (normalize(value).equals(normalize(key)) && !WEAK_VALUES.contains(lower));
    }

    private static boolean isTemplate(String value) {
        return TEMPLATE.matcher(value).matches();
    }

    private Confidence grade(String value) {
        if (WEAK_VALUES.contains(value.toLowerCase(Locale.ROOT))) {
            return Confidence.LOW;
        }
        boolean mixed = value.chars().anyMatch(c -> !Character.isLetter(c) && c != '_' && c != '-');
        return mixed || value.length() >= 12 ? Confidence.MEDIUM : Confidence.LOW;
    }

    private static FileKind kindOf(String filePath) {
        if (filePath == null) {
            return FileKind.CONFIG;
        }
        String name = filePath.toLowerCase(Locale.ROOT);
        String ext = name.substring(name.lastIndexOf('.') + 1);
        return CODE_EXTENSIONS.contains(ext) ? FileKind.CODE : FileKind.CONFIG;
    }

    private static boolean isComment(String line) {
        String s = line.stripLeading();
        return s.startsWith("//") || s.startsWith("#") || s.startsWith("*") || s.startsWith("/*");
    }

    private static String normalize(String s) {
        return s.replaceAll("[_.\\-]", "").toLowerCase(Locale.ROOT);
    }

    private static String firstNonNull(String... values) {
        for (String v : values) {
            if (v != null) {
                return v;
            }
        }
        return null;
    }

    private record Context(String commitId, String filePath, int lineNumber,
                           String line, Map<String, Finding> found) {
        void add(String type, String value, Confidence confidence) {
            found.putIfAbsent(value,
                    new Finding(commitId, type, value, filePath, lineNumber, confidence, line));
        }
    }
}
