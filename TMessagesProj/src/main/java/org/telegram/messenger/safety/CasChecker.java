package org.telegram.messenger.safety;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Optional check against CAS (Combot Anti-Spam), a public list of accounts banned for spam in
 * many groups. Off by default. When you switch it on and tap "Check ban list", only the
 * person's numeric ID is sent to api.cas.chat, nothing from your chats.
 * <p>
 * CAS asks for an API key from Combot, and a "Powered by CAS" credit for commercial use.
 */
public final class CasChecker {

    public static final String ENDPOINT = "https://api.cas.chat/check";

    /** The answer: banned, not banned, or null when the check couldn't run. */
    public static final class Result {
        public final Boolean banned;
        public final int offenses;
        public final String error;

        Result(Boolean banned, int offenses, String error) {
            this.banned = banned;
            this.offenses = offenses;
            this.error = error;
        }
    }

    private final String endpoint;

    public CasChecker() {
        this(ENDPOINT);
    }

    /** For tests: point the checker at a local server. */
    public CasChecker(String endpoint) {
        this.endpoint = endpoint;
    }

    public Result check(long userId, String apiKey) {
        if (userId <= 0) return new Result(null, 0, "bad_id");
        HttpURLConnection c = null;
        try {
            StringBuilder u = new StringBuilder(endpoint).append("?user_id=").append(userId);
            if (apiKey != null && !apiKey.isEmpty()) {
                u.append("&api_key=").append(URLEncoder.encode(apiKey, "UTF-8"));
            }
            c = (HttpURLConnection) new URL(u.toString()).openConnection();
            c.setConnectTimeout(6000);
            c.setReadTimeout(6000);
            c.setUseCaches(false);
            c.setInstanceFollowRedirects(false);
            c.setRequestProperty("Accept", "application/json");
            int code = c.getResponseCode();
            if (code != 200) return new Result(null, 0, "http_" + code);
            String body = read(c.getInputStream());
            return parse(body);
        } catch (Exception e) {
            return new Result(null, 0, e.getClass().getSimpleName());
        } finally {
            if (c != null) c.disconnect();
        }
    }

    private static final Pattern OK = Pattern.compile("\"ok\"\\s*:\\s*(true|false)");
    private static final Pattern OFFENSES = Pattern.compile("\"offenses\"\\s*:\\s*(\\d+)");

    /** CAS answers {"ok":true,"result":{...}} for a banned account and {"ok":false,...} otherwise. */
    static Result parse(String body) {
        if (body == null) return new Result(null, 0, "empty");
        Matcher ok = OK.matcher(body);
        if (!ok.find()) return new Result(null, 0, "unreadable");
        boolean banned = Boolean.parseBoolean(ok.group(1));
        int offenses = 0;
        Matcher off = OFFENSES.matcher(body);
        if (banned && off.find()) {
            try {
                offenses = Integer.parseInt(off.group(1));
            } catch (NumberFormatException ignore) {
            }
        }
        return new Result(banned, offenses, null);
    }

    private static String read(InputStream in) throws java.io.IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int n;
        while ((n = in.read(buf)) > 0 && out.size() < 16 * 1024) out.write(buf, 0, n);
        in.close();
        return new String(out.toByteArray(), StandardCharsets.UTF_8);
    }
}
