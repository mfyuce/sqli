/**
 * Standalone benchmark for the fingerprint-based SQLi detector (Java).
 * Mirrors the canonicalization pipeline from GrafanaSqlHashValidator / GrafanaSQLProcessor.
 *
 * Usage: javac SqliBench.java && java SqliBench ../data
 */

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;
import java.util.regex.*;

public class SqliBench {

    // --- Regex patterns (mirrors GrafanaSQLProcessor.java) ---
    static final Pattern TIMESTAMP_LITERAL = Pattern.compile("(?i)TIMESTAMP\\s*'[^']*'");
    // Use non-backtracking patterns to avoid StackOverflow on long SQL
    static final Pattern SINGLE_QUOTED     = Pattern.compile("'[^']*(?:''[^']*)*'");
    static final Pattern DOUBLE_QUOTED     = Pattern.compile("\"[^\"\\\\]*(?:\\\\.[^\"\\\\]*)*\"");
    static final Pattern NUMERIC_CONSTANT  = Pattern.compile("\\b\\d+(\\.\\d+)?[smhdMy]?\\b");
    static final Pattern BOOLEAN_NULL      = Pattern.compile("(?i)\\b(true|false|null)\\b");
    static final Pattern ARRAY_LITERAL     = Pattern.compile("(?i)ARRAY\\s*\\[[^\\]]*\\]");
    static final Pattern MAP_LITERAL       = Pattern.compile("(?i)MAP\\s*\\([^)]*\\)");
    static final Pattern CAST_EXPRESSION   = Pattern.compile("(?i)CAST\\s*\\([^)]*\\)");
    static final Pattern UUID_PATTERN      = Pattern.compile(
        "(?i)[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}");

    static final String CONST = "__CONST__";

    // Finds JSON bodies embedded in SQL as a Quickwit catalog table name:
    //   FROM|JOIN catalog.db.schema.table."{...}"
    // Only this shape is real JSON. Trino raw_query(query => '...') bodies,
    // Quickwit aggs DSL ([field=value, ...]), InfluxDB Flux literals, and
    // Postgres SQL bodies in the same catalog-path position are NOT JSON
    // and fall through to the outer DOUBLE_QUOTED strip. See the memory
    // note project_raw_query_semantics for the full story.
    static final Pattern JSON_ENVELOPE = Pattern.compile(
        "(?i)(?:FROM|JOIN)\\s+" +
        "(?:quickwit|maya_tenant|maya_envanter|maya_grafana)\\." +
        "(?:[A-Za-z_][A-Za-z0-9_]*\\.){0,2}[A-Za-z_][A-Za-z0-9_]*" +
        "\\.\"(\\{(?:[^\"]|\"\")*?\\})\""
    );

    // --- Agg-aware key classification (mirrors main.rs) ---
    static final Set<String> STRUCTURAL_KEYS = Set.of(
        "field", "order", "missing", "start_timestamp", "end_timestamp",
        "aggs", "aggregations", "terms", "avg", "sum", "min", "max",
        "cardinality", "histogram", "date_histogram", "filters", "range",
        "composite", "nested", "reverse_nested", "significant_terms",
        "percentiles", "stats", "extended_stats", "value_count", "top_hits",
        "filter", "global", "sampler", "adjacency_matrix",
        "bool", "must", "must_not", "should", "match", "match_phrase",
        "term", "exists", "prefix", "wildcard", "regexp", "fuzzy",
        "and", "or", "not", "in",
        "type", "sort", "_source", "query", "agg_type"
    );
    static final Set<String> PARAMETER_KEYS = Set.of(
        "size", "interval", "fixed_interval", "calendar_interval",
        "min_doc_count", "shard_size", "missing_bucket", "offset",
        "format", "time_zone", "include", "exclude",
        "precision_threshold", "sigma", "percents", "keyed",
        "number_of_significant_value_digits", "from", "to",
        "mask", "background_filter"
    );
    static final Set<String> DANGEROUS_KEYS = Set.of(
        "script", "inline", "painless", "params"
    );

    // Minimal recursive-descent JSON walker with agg-aware key classification.
    // Structural keys: preserve value. Parameter keys: __CONST__. Dangerous: __DANGEROUS__.
    static String scrubJsonBlob(String json) {
        int[] pos = {0};
        try {
            StringBuilder out = new StringBuilder();
            skipWs(json, pos);
            walkJsonValue(json, pos, out);
            return out.toString();
        } catch (RuntimeException e) {
            return json;
        }
    }

    /** Skip over a JSON value without emitting anything (for structural preserve / parameter strip). */
    static void skipJsonValue(String s, int[] pos) {
        skipWs(s, pos);
        if (pos[0] >= s.length()) throw new RuntimeException("eof");
        char c = s.charAt(pos[0]);
        if (c == '{') {
            pos[0]++; skipWs(s, pos);
            while (pos[0] < s.length() && s.charAt(pos[0]) != '}') {
                if (s.charAt(pos[0]) == ',') { pos[0]++; skipWs(s, pos); }
                readJsonString(s, pos); skipWs(s, pos);
                if (pos[0] < s.length() && s.charAt(pos[0]) == ':') pos[0]++;
                skipJsonValue(s, pos); skipWs(s, pos);
            }
            if (pos[0] < s.length()) pos[0]++;
        } else if (c == '[') {
            pos[0]++; skipWs(s, pos);
            while (pos[0] < s.length() && s.charAt(pos[0]) != ']') {
                if (s.charAt(pos[0]) == ',') { pos[0]++; skipWs(s, pos); }
                skipJsonValue(s, pos); skipWs(s, pos);
            }
            if (pos[0] < s.length()) pos[0]++;
        } else if (c == '"') {
            readJsonString(s, pos);
        } else {
            while (pos[0] < s.length() && ",]}".indexOf(s.charAt(pos[0])) < 0
                    && !Character.isWhitespace(s.charAt(pos[0]))) {
                pos[0]++;
            }
        }
    }

    static void skipWs(String s, int[] pos) {
        while (pos[0] < s.length() && Character.isWhitespace(s.charAt(pos[0]))) pos[0]++;
    }

    static void walkJsonValue(String s, int[] pos, StringBuilder out) {
        skipWs(s, pos);
        if (pos[0] >= s.length()) throw new RuntimeException("eof");
        char c = s.charAt(pos[0]);
        if (c == '{') {
            pos[0]++;
            out.append('{');
            skipWs(s, pos);
            boolean first = true;
            while (pos[0] < s.length() && s.charAt(pos[0]) != '}') {
                if (!first) {
                    if (s.charAt(pos[0]) != ',') throw new RuntimeException("comma");
                    pos[0]++;
                    out.append(',');
                    skipWs(s, pos);
                }
                String key = readJsonString(s, pos);
                out.append('"').append(escapeJsonString(key)).append('"').append(':');
                skipWs(s, pos);
                if (pos[0] >= s.length() || s.charAt(pos[0]) != ':') throw new RuntimeException("colon");
                pos[0]++;
                if (key.equals("query")) {
                    // "query" with string value: canonicalize constants inside
                    // "query" with object value: recurse (bool query etc.)
                    skipWs(s, pos);
                    if (pos[0] < s.length() && s.charAt(pos[0]) == '"') {
                        String qval = readJsonString(s, pos);
                        qval = NUMERIC_CONSTANT.matcher(qval).replaceAll(CONST);
                        qval = BOOLEAN_NULL.matcher(qval).replaceAll(CONST);
                        qval = ARRAY_LITERAL.matcher(qval).replaceAll("ARRAY[__CONST__]");
                        qval = qval.replace(":* ", ":__CONST__* ");
                        qval = normalizeUuidAndNumbers(qval);
                        out.append('"').append(escapeJsonString(qval)).append('"');
                    } else {
                        walkJsonValue(s, pos, out);
                    }
                } else if (STRUCTURAL_KEYS.contains(key)) {
                    // Structural: object/array -> recurse, leaf -> preserve
                    skipWs(s, pos);
                    if (pos[0] < s.length() && (s.charAt(pos[0]) == '{' || s.charAt(pos[0]) == '[')) {
                        walkJsonValue(s, pos, out);
                    } else {
                        int vStart = pos[0];
                        skipJsonValue(s, pos);
                        out.append(s, vStart, pos[0]);
                    }
                } else if (PARAMETER_KEYS.contains(key)) {
                    skipJsonValue(s, pos);
                    out.append("\"__CONST__\"");
                } else if (DANGEROUS_KEYS.contains(key)) {
                    skipJsonValue(s, pos);
                    out.append("\"__DANGEROUS__\"");
                } else {
                    walkJsonValue(s, pos, out);
                }
                skipWs(s, pos);
                first = false;
            }
            if (pos[0] >= s.length()) throw new RuntimeException("unclosed object");
            pos[0]++;
            out.append('}');
        } else if (c == '[') {
            pos[0]++;
            out.append('[');
            skipWs(s, pos);
            boolean first = true;
            while (pos[0] < s.length() && s.charAt(pos[0]) != ']') {
                if (!first) {
                    if (s.charAt(pos[0]) != ',') throw new RuntimeException("comma");
                    pos[0]++;
                    out.append(',');
                    skipWs(s, pos);
                }
                walkJsonValue(s, pos, out);
                skipWs(s, pos);
                first = false;
            }
            if (pos[0] >= s.length()) throw new RuntimeException("unclosed array");
            pos[0]++;
            out.append(']');
        } else if (c == '"') {
            readJsonString(s, pos);
            out.append("\"__CONST__\"");
        } else {
            while (pos[0] < s.length() && ",]}".indexOf(s.charAt(pos[0])) < 0
                    && !Character.isWhitespace(s.charAt(pos[0]))) {
                pos[0]++;
            }
            out.append("\"__CONST__\"");
        }
    }

    static String readJsonString(String s, int[] pos) {
        if (pos[0] >= s.length() || s.charAt(pos[0]) != '"') throw new RuntimeException("string");
        pos[0]++;
        StringBuilder sb = new StringBuilder();
        while (pos[0] < s.length()) {
            char c = s.charAt(pos[0]);
            if (c == '"') { pos[0]++; return sb.toString(); }
            if (c == '\\') {
                pos[0]++;
                if (pos[0] >= s.length()) break;
                char e = s.charAt(pos[0]);
                sb.append(e == 'n' ? '\n' : e == 't' ? '\t' : e == 'r' ? '\r' : e);
                pos[0]++;
            } else {
                sb.append(c);
                pos[0]++;
            }
        }
        throw new RuntimeException("unclosed string");
    }

    static String escapeJsonString(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    // Find every catalog-path JSON envelope in sql and rewrite each body to
    // its scrubbed canonical form. Trino doubles inner `"` to `""` inside
    // the identifier, so we unescape before parsing and re-escape after.
    static String scrubSqlJson(String sql) {
        if (sql.indexOf('{') < 0) return sql;
        Matcher m = JSON_ENVELOPE.matcher(sql);
        StringBuffer out = new StringBuffer();
        while (m.find()) {
            String raw = m.group(1);
            String unescaped = raw.replace("\"\"", "\"");
            String scrubbed = scrubJsonBlob(unescaped);
            String reescaped = scrubbed.replace("\"", "\"\"");
            String full = m.group(0);
            String replacement = full.substring(0, full.indexOf(raw))
                + reescaped
                + full.substring(full.indexOf(raw) + raw.length());
            m.appendReplacement(out, Matcher.quoteReplacement(replacement));
        }
        m.appendTail(out);
        return out.toString();
    }

    static String stripConstants(String sql) {
        sql = TIMESTAMP_LITERAL.matcher(sql).replaceAll("TIMESTAMP '__CONST__'");
        sql = SINGLE_QUOTED.matcher(sql).replaceAll("'__CONST__'");
        sql = DOUBLE_QUOTED.matcher(sql).replaceAll("\"__CONST__\"");
        sql = NUMERIC_CONSTANT.matcher(sql).replaceAll(CONST);
        sql = BOOLEAN_NULL.matcher(sql).replaceAll(CONST);
        sql = ARRAY_LITERAL.matcher(sql).replaceAll("ARRAY[__CONST__]");
        sql = MAP_LITERAL.matcher(sql).replaceAll("MAP(__CONST__)");
        sql = CAST_EXPRESSION.matcher(sql).replaceAll("CAST(__CONST__)");
        return sql;
    }

    static String normalizeUuidAndNumbers(String s) {
        s = UUID_PATTERN.matcher(s).replaceAll(CONST);
        s = NUMERIC_CONSTANT.matcher(s).replaceAll(CONST);
        s = s.replaceAll("\\s+", " ").trim();
        s = s.replace("__CONST__ __CONST__", CONST);
        while (s.contains("__CONST____CONST__")) {
            s = s.replace("__CONST____CONST__", CONST);
        }
        return s;
    }

    /** Isolate block and line comments onto their own lines, skip string literals. */
    static String isolateComments(String sql) {
        StringBuilder out = new StringBuilder(sql.length());
        int i = 0, n = sql.length();
        while (i < n) {
            char ch = sql.charAt(i);
            // single-quoted string
            if (ch == '\'') {
                out.append(ch); i++;
                while (i < n) {
                    if (sql.charAt(i) == '\'') {
                        out.append('\''); i++;
                        if (i < n && sql.charAt(i) == '\'') { out.append('\''); i++; }
                        else break;
                    } else { out.append(sql.charAt(i)); i++; }
                }
            // double-quoted identifier
            } else if (ch == '"') {
                out.append(ch); i++;
                while (i < n && sql.charAt(i) != '"') { out.append(sql.charAt(i)); i++; }
                if (i < n) { out.append('"'); i++; }
            // block comment
            } else if (ch == '/' && i + 1 < n && sql.charAt(i + 1) == '*') {
                out.append('\n'); i += 2;
                while (i + 1 < n && !(sql.charAt(i) == '*' && sql.charAt(i + 1) == '/')) i++;
                if (i + 1 < n) i += 2;
                out.append('\n');
            // line comment --
            } else if (ch == '-' && i + 1 < n && sql.charAt(i + 1) == '-') {
                out.append('\n');
                while (i < n && sql.charAt(i) != '\n') { out.append(sql.charAt(i)); i++; }
            // MySQL # comment
            } else if (ch == '#') {
                out.append('\n');
                while (i < n && sql.charAt(i) != '\n') { out.append(sql.charAt(i)); i++; }
            } else { out.append(ch); i++; }
        }
        return out.toString();
    }

    /** Isolate comments then strip comment-only lines. */
    static String replaceComments(String sql) {
        String isolated = isolateComments(sql);
        StringBuilder out = new StringBuilder();
        for (String line : isolated.split("\n", -1)) {
            String t = line.stripLeading();
            if (t.startsWith("--") || t.startsWith("//") || t.startsWith("#")) continue;
            if (out.length() > 0) out.append('\n');
            out.append(line);
        }
        return out.toString();
    }

    static String canonicalize(String sql) {
        String s = replaceComments(sql);
        s = scrubSqlJson(s);
        s = stripConstants(s);
        s = normalizeUuidAndNumbers(s);
        s = s.toLowerCase();
        s = s.replace(" ", "");
        s = s.replace("'", "");
        s = s.replace("\"", "");
        s = s.replace(",", "");
        s = s.replace("-", "");
        s = s.replace("+", "");
        s = s.replace("*", "");
        while (s.contains("__const____const__")) {
            s = s.replace("__const____const__", "__const__");
        }
        return s;
    }

    static String fingerprint(String sql) throws Exception {
        String canon = canonicalize(sql);
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] hash = md.digest(canon.getBytes(StandardCharsets.UTF_8));
        StringBuilder sb = new StringBuilder();
        for (byte b : hash) sb.append(String.format("%02x", b));
        return sb.toString();
    }

    static final int MIN_CANONICAL_LEN = 8;

    // Canonicalize once and return either the fingerprint or null when the
    // canonical form is shorter than MIN_CANONICAL_LEN, meaning the query
    // should be auto-flagged as suspicious without consulting the allowlist.
    // Halves the per-query regex cost compared to calling canonicalize twice.
    static String classify(String sql) throws Exception {
        String canon = canonicalize(sql);
        if (canon.length() < MIN_CANONICAL_LEN) return null;
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] hash = md.digest(canon.getBytes(StandardCharsets.UTF_8));
        StringBuilder sb = new StringBuilder();
        for (byte b : hash) sb.append(String.format("%02x", b));
        return sb.toString();
    }

    static List<String> loadCsv(String path) throws IOException {
        List<String> rows = new ArrayList<>();
        try (BufferedReader br = Files.newBufferedReader(Path.of(path))) {
            String header = br.readLine(); // skip header: "sql,source"
            String line;
            while ((line = br.readLine()) != null) {
                if (line.isEmpty()) continue;
                String sql;
                if (line.startsWith("\"")) {
                    // Quoted field: find closing quote (handle escaped "")
                    StringBuilder sb = new StringBuilder();
                    // May span multiple lines
                    String current = line.substring(1); // skip opening quote
                    while (true) {
                        int q = current.indexOf('"');
                        while (q >= 0 && q + 1 < current.length() && current.charAt(q + 1) == '"') {
                            sb.append(current, 0, q + 1); // include one quote
                            current = current.substring(q + 2);
                            q = current.indexOf('"');
                        }
                        if (q >= 0) {
                            sb.append(current, 0, q);
                            break;
                        }
                        sb.append(current).append('\n');
                        current = br.readLine();
                        if (current == null) break;
                    }
                    sql = sb.toString();
                } else {
                    // Unquoted: take everything before the last comma (source field)
                    int lastComma = line.lastIndexOf(',');
                    sql = lastComma > 0 ? line.substring(0, lastComma) : line;
                }
                sql = sql.trim();
                if (!sql.isEmpty()) rows.add(sql);
            }
        }
        return rows;
    }

    public static void main(String[] args) throws Exception {
        // Support: <exe> <data_dir> OR <exe> --benign <path> --malicious <path>
        String benignPath, maliciousPath;
        if (Arrays.asList(args).contains("--benign")) {
            int bi = Arrays.asList(args).indexOf("--benign") + 1;
            int mi = Arrays.asList(args).indexOf("--malicious") + 1;
            benignPath = args[bi];
            maliciousPath = args[mi];
        } else {
            String dataDir = args.length > 0 ? args[0] : "../data";
            benignPath = dataDir + "/benign.csv";
            maliciousPath = dataDir + "/malicious.csv";
        }

        List<String> benign = loadCsv(benignPath);
        List<String> malicious = loadCsv(maliciousPath);
        System.out.printf("Loaded %d benign + %d malicious = %d total%n",
            benign.size(), malicious.size(), benign.size() + malicious.size());

        // Training: build allowlist, refusing short-canonical rows
        long trainStart = System.nanoTime();
        Set<String> allowlist = new HashSet<>();
        for (String sql : benign) {
            String fp = classify(sql);
            if (fp != null) allowlist.add(fp);
        }
        long trainElapsed = System.nanoTime() - trainStart;
        System.out.printf("Allowlist: %d fingerprints (built in %.1fms)%n",
            allowlist.size(), trainElapsed / 1e6);

        // Warm up JIT
        for (int i = 0; i < 1000; i++) classify("SELECT 1 FROM test WHERE id = 42");

        // Benchmark
        int tp = 0, fp = 0, tn = 0, fn = 0;
        long detectStart = System.nanoTime();

        for (String sql : malicious) {
            String h = classify(sql);
            boolean flagged = (h == null) || !allowlist.contains(h);
            if (flagged) tp++; else fn++;
        }
        for (String sql : benign) {
            String h = classify(sql);
            boolean flagged = (h == null) || !allowlist.contains(h);
            if (flagged) fp++; else tn++;
        }

        long detectElapsed = System.nanoTime() - detectStart;
        double total = tp + fp + tn + fn;
        double avgUs = detectElapsed / 1000.0 / total;
        double totalSec = detectElapsed / 1e9;

        System.out.println("\n=== Results (Java native) ===");
        System.out.printf("TP: %d, FP: %d, TN: %d, FN: %d%n", tp, fp, tn, fn);
        System.out.printf("TPR:      %.2f%%%n", tp / (double)(tp + fn) * 100);
        System.out.printf("FPR:      %.3f%%%n", fp / (double)(fp + tn) * 100);
        System.out.printf("Accuracy: %.2f%%%n", (tp + tn) / total * 100);
        System.out.printf("Avg latency: %.1f μs/query%n", avgUs);
        System.out.printf("Total time:  %.3f s (%d queries)%n", totalSec, (int)total);
        System.out.printf("Throughput:  %.0f queries/sec%n", total / totalSec);
    }
}
