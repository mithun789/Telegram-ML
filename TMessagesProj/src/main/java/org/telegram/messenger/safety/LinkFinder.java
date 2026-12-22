package org.telegram.messenger.safety;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Finds web addresses typed as plain text in a message, for when Telegram didn't mark them as
 * links (for example "paypal-verify.top/login" with no "https://"). Pure Java, so it can be tested.
 */
public final class LinkFinder {

    private LinkFinder() {
    }

    public static final int MAX_LINKS = 10;

    /** Endings common in scam links. File endings like .cs or .md aren't here, so code chat isn't read as links. */
    private static final String ENDINGS = "com|net|org|io|me|app|xyz|top|lk|info|biz|ru|cc|co|link|click|live|site|online|shop|vip|icu|buzz|cfd|sbs|rest|bond|store|tk|ml|ga|cf|gq|in|us|uk";

    private static final Pattern PLAIN_URL = Pattern.compile(
            "(?i)(?<![@\\w.-])((?:https?://|www\\.)[^\\s<>\"]+|[a-z0-9](?:[a-z0-9-]{0,62})(?:\\.[a-z0-9-]{1,63})*\\.(?:" + ENDINGS + ")(?![\\w-])(?:[/?#][^\\s<>\"]*)?)");

    /** Web addresses in the text, in order, without trailing punctuation, at most {@link #MAX_LINKS}. */
    public static List<String> find(String text) {
        List<String> out = new ArrayList<>();
        if (text == null || text.isEmpty()) return out;
        Matcher m = PLAIN_URL.matcher(text);
        while (m.find() && out.size() < MAX_LINKS) {
            String url = trimPunctuation(m.group(1));
            if (!url.isEmpty() && !out.contains(url)) out.add(url);
        }
        return out;
    }

    static String trimPunctuation(String url) {
        while (!url.isEmpty() && ".,;:!?)]}'\"".indexOf(url.charAt(url.length() - 1)) >= 0) {
            // Keep a closing bracket that belongs to the address, as in wiki links: .../Foo_(bar)
            char last = url.charAt(url.length() - 1);
            if (last == ')' && url.indexOf('(') >= 0 && count(url, '(') >= count(url, ')')) break;
            url = url.substring(0, url.length() - 1);
        }
        return url;
    }

    private static int count(String s, char c) {
        int n = 0;
        for (int i = 0; i < s.length(); i++) if (s.charAt(i) == c) n++;
        return n;
    }
}
