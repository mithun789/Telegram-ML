package org.telegram.messenger.safety;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Looks inside a link only when you ask: follows its redirects one by one and reads the page title.
 * <p>
 * This does contact the site, so the site sees your IP address and learns the link was opened.
 * To keep it as safe as possible it runs no JavaScript, sends no cookies and no Telegram data,
 * uses a plain browser name, stops after a few redirects, a few seconds and 64 KB, and checks
 * every hop with {@link LinkAnalyzer} before going on.
 */
public final class LinkInspector {

    public static final int MAX_REDIRECTS = 6;
    public static final int TIMEOUT_MS = 6000;
    public static final int MAX_BYTES = 64 * 1024;
    private static final String USER_AGENT = "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Mobile Safari/537.36";
    private static final Pattern TITLE = Pattern.compile("<title[^>]*>(.*?)</title>", Pattern.CASE_INSENSITIVE | Pattern.DOTALL);
    private static final Pattern META_REFRESH = Pattern.compile(
            "<meta[^>]+http-equiv=[\"']?refresh[\"']?[^>]*content=[\"']?\\d+\\s*;\\s*url=([^\"'>]+)", Pattern.CASE_INSENSITIVE);
    private static final Pattern PASSWORD_FIELD = Pattern.compile("<input[^>]+type=[\"']?password", Pattern.CASE_INSENSITIVE);

    public static final class Hop {
        public final String url;
        public final int status;
        public final LinkAnalyzer.Report report;

        Hop(String url, int status, LinkAnalyzer.Report report) {
            this.url = url;
            this.status = status;
            this.report = report;
        }
    }

    public static final class Result {
        public final List<Hop> hops;
        public final String finalUrl;
        public final String contentType;
        public final long contentLength;
        public final String fileName;
        public final String title;
        public final boolean asksForPassword;
        public final Verdict verdict;
        public final String error;

        Result(List<Hop> hops, String finalUrl, String contentType, long contentLength, String fileName,
               String title, boolean asksForPassword, Verdict verdict, String error) {
            this.hops = Collections.unmodifiableList(hops);
            this.finalUrl = finalUrl;
            this.contentType = contentType;
            this.contentLength = contentLength;
            this.fileName = fileName;
            this.title = title;
            this.asksForPassword = asksForPassword;
            this.verdict = verdict;
            this.error = error;
        }
    }

    private final LinkAnalyzer analyzer;

    public LinkInspector(LinkAnalyzer analyzer) {
        this.analyzer = analyzer;
    }

    /** Blocking. Call it off the main thread. */
    public Result inspect(String startUrl) {
        List<Hop> hops = new ArrayList<>();
        Verdict worst = Verdict.NO_RED_FLAGS;
        String current = startUrl;
        if (current != null && !current.contains("://")) current = "https://" + current;
        String contentType = null;
        long length = -1;
        String fileName = null;
        String title = null;
        boolean password = false;
        try {
            for (int i = 0; i <= MAX_REDIRECTS; i++) {
                LinkAnalyzer.Report report = analyzer.analyze(current);
                worst = Verdict.max(worst, report.verdict);
                String scheme = current.toLowerCase(Locale.ROOT);
                if (!scheme.startsWith("http://") && !scheme.startsWith("https://")) {
                    hops.add(new Hop(current, 0, report));
                    return new Result(hops, current, null, -1, null, null, false, worst, "The link leads to a non-web address, so it wasn't opened.");
                }
                if (report.verdict == Verdict.DANGEROUS) {
                    hops.add(new Hop(current, 0, report));
                    return new Result(hops, current, null, -1, null, null, false, worst, "Stopped before contacting a dangerous site.");
                }
                HttpURLConnection c = (HttpURLConnection) new URL(current).openConnection();
                c.setInstanceFollowRedirects(false);
                c.setUseCaches(false);
                c.setConnectTimeout(TIMEOUT_MS);
                c.setReadTimeout(TIMEOUT_MS);
                c.setRequestMethod("GET");
                c.setRequestProperty("User-Agent", USER_AGENT);
                c.setRequestProperty("Accept", "text/html,*/*;q=0.5");
                c.setRequestProperty("Range", "bytes=0-" + (MAX_BYTES - 1));
                int status = c.getResponseCode();
                hops.add(new Hop(current, status, report));
                if (status >= 300 && status < 400) {
                    String location = c.getHeaderField("Location");
                    c.disconnect();
                    if (location == null) break;
                    current = URI.create(current).resolve(location.trim()).toString();
                    continue;
                }
                contentType = c.getContentType();
                length = c.getContentLengthLong();
                String disposition = c.getHeaderField("Content-Disposition");
                fileName = fileNameFrom(disposition);
                if (contentType != null && contentType.toLowerCase(Locale.ROOT).contains("html")) {
                    String html = readLimited(c);
                    Matcher t = TITLE.matcher(html);
                    if (t.find()) title = cleanTitle(t.group(1));
                    password = PASSWORD_FIELD.matcher(html).find();
                    Matcher refresh = META_REFRESH.matcher(html);
                    c.disconnect();
                    if (refresh.find() && i < MAX_REDIRECTS) {
                        current = URI.create(current).resolve(refresh.group(1).trim()).toString();
                        title = null;
                        password = false;
                        continue;
                    }
                } else {
                    c.disconnect();
                }
                if (fileName == null) {
                    String path = URI.create(current).getPath();
                    if (path != null && path.lastIndexOf('/') >= 0 && path.substring(path.lastIndexOf('/') + 1).contains(".")) {
                        fileName = path.substring(path.lastIndexOf('/') + 1);
                    }
                }
                if (fileName != null) worst = Verdict.max(worst, LinkAnalyzer.fileVerdict(fileName));
                if (contentType != null && contentType.toLowerCase(Locale.ROOT).contains("android.package-archive")) {
                    worst = Verdict.max(worst, Verdict.SUSPICIOUS);
                }
                if (password && !LinkAnalyzer.isOfficialSite(LinkAnalyzer.registrableDomain(URI.create(current).getHost()))) {
                    worst = Verdict.max(worst, Verdict.SUSPICIOUS);
                }
                return new Result(hops, current, contentType, length, fileName, title, password, worst, null);
            }
            return new Result(hops, current, contentType, length, fileName, title, password, worst, "Too many redirects. Scam links often bounce around to hide.");
        } catch (Exception e) {
            return new Result(hops, current, contentType, length, fileName, title, password, worst,
                    "Couldn't reach the site (" + e.getClass().getSimpleName() + ").");
        }
    }

    static String fileNameFrom(String disposition) {
        if (disposition == null) return null;
        Matcher m = Pattern.compile("filename\\*?=(?:UTF-8'')?\"?([^\";]+)\"?", Pattern.CASE_INSENSITIVE).matcher(disposition);
        return m.find() ? m.group(1).trim() : null;
    }

    static String cleanTitle(String raw) {
        String t = raw.replaceAll("<[^>]+>", " ")
                .replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">")
                .replace("&quot;", "\"").replace("&#39;", "'").replace("&nbsp;", " ")
                .replaceAll("\\s+", " ").trim();
        return t.length() > 120 ? t.substring(0, 117) + "..." : t;
    }

    private static String readLimited(HttpURLConnection c) throws Exception {
        try (InputStream in = c.getInputStream()) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int total = 0;
            int n;
            while (total < MAX_BYTES && (n = in.read(buf, 0, Math.min(buf.length, MAX_BYTES - total))) > 0) {
                out.write(buf, 0, n);
                total += n;
            }
            return new String(out.toByteArray(), StandardCharsets.UTF_8);
        }
    }
}
