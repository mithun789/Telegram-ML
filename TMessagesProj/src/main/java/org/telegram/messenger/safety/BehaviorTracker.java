package org.telegram.messenger.safety;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Remembers, on this phone only, how each sender has behaved in the messages you've seen:
 * risky links, scam-like texts, app files, and whether their very first message to you
 * already pushed a link. Telegram doesn't share report counts, so this is the closest honest
 * picture of "how this person behaves", built only from what reached you.
 * <p>
 * Nothing here is sent anywhere. Each message counts once, even if you scroll past it again.
 */
public final class BehaviorTracker {

    /** Where the numbers are kept. On Android this is a private SharedPreferences file. */
    public interface Store {
        String get(String key);

        void put(String key, String value);

        void remove(String key);
    }

    /** What one message showed, as worked out by the other checkers. */
    public static final class Event {
        public long senderId;
        public long chatId;
        public int messageId;
        /** Message date in seconds. */
        public int date;
        public boolean privateChat;
        public boolean outgoing;
        public int links;
        public int suspiciousLinks;
        public int dangerousLinks;
        public boolean scamText;
        public boolean appFile;
    }

    /** One sender's record. */
    public static final class Stats {
        public int firstSeen;
        public int lastSeen;
        public int linkMessages;
        public int suspiciousLinks;
        public int dangerousLinks;
        public int scamMessages;
        public int appFiles;
        /** Their first private message to you already had a link or a file. */
        public boolean firstPrivateMessageHadLink;
        /** Date of the earliest private message from them seen so far. Scrolling up can find earlier ones. */
        int firstPrivateDate;
        /** Chats where they posted something risky, up to MAX_CHATS. */
        final Set<Long> riskyChats = new LinkedHashSet<>();
        /** Messages already counted, newest last, up to MAX_COUNTED. */
        final Deque<String> counted = new ArrayDeque<>();

        public int riskyChatCount() {
            return riskyChats.size();
        }

        public boolean isEmpty() {
            return linkMessages == 0 && scamMessages == 0 && appFiles == 0 && firstSeen == 0;
        }
    }

    static final int MAX_CHATS = 8;
    static final int MAX_COUNTED = 80;
    private static final String PREFIX = "beh_";
    private static final String VERSION = "1";

    private final Store store;

    public BehaviorTracker(Store store) {
        this.store = store;
    }

    /** Records a message. Returns true if it was new and changed the sender's record. */
    public synchronized boolean record(Event e) {
        if (e == null || e.outgoing || e.senderId <= 0) return false;
        Stats s = get(e.senderId);
        String key = e.chatId + ":" + e.messageId;
        if (s.counted.contains(key)) return false;

        boolean notable = e.links > 0 || e.scamText || e.appFile;
        boolean changed = false;
        if (e.date > 0) {
            if (s.firstSeen == 0 || e.date < s.firstSeen) {
                s.firstSeen = e.date;
                changed = true;
            }
            if (e.date > s.lastSeen) {
                s.lastSeen = e.date;
                changed = true;
            }
        }
        if (e.privateChat && e.date > 0 && (s.firstPrivateDate == 0 || e.date < s.firstPrivateDate)) {
            s.firstPrivateDate = e.date;
            s.firstPrivateMessageHadLink = e.links > 0 || e.appFile;
            changed = true;
        }
        if (notable) {
            if (e.links > 0) s.linkMessages++;
            s.suspiciousLinks += Math.max(0, e.suspiciousLinks);
            s.dangerousLinks += Math.max(0, e.dangerousLinks);
            if (e.scamText) s.scamMessages++;
            if (e.appFile) s.appFiles++;
            boolean risky = e.suspiciousLinks > 0 || e.dangerousLinks > 0 || e.scamText || e.appFile;
            if (risky && s.riskyChats.size() < MAX_CHATS) s.riskyChats.add(e.chatId);
            s.counted.addLast(key);
            while (s.counted.size() > MAX_COUNTED) s.counted.removeFirst();
            changed = true;
        }
        if (changed) save(e.senderId, s);
        return changed;
    }

    public synchronized Stats get(long senderId) {
        Stats s = new Stats();
        String raw = store.get(PREFIX + senderId);
        if (raw != null) decode(raw, s);
        return s;
    }

    /** Forgets everything about one sender. */
    public synchronized void forget(long senderId) {
        store.remove(PREFIX + senderId);
    }

    private void save(long senderId, Stats s) {
        store.put(PREFIX + senderId, encode(s));
    }

    static String encode(Stats s) {
        StringBuilder sb = new StringBuilder(VERSION);
        sb.append('|').append(s.firstSeen)
                .append('|').append(s.lastSeen)
                .append('|').append(s.linkMessages)
                .append('|').append(s.suspiciousLinks)
                .append('|').append(s.dangerousLinks)
                .append('|').append(s.scamMessages)
                .append('|').append(s.appFiles)
                .append('|').append(s.firstPrivateMessageHadLink ? 1 : 0)
                .append('|').append(s.firstPrivateDate)
                .append('|').append(join(new ArrayList<Object>(s.riskyChats)))
                .append('|').append(join(new ArrayList<Object>(s.counted)));
        return sb.toString();
    }

    static void decode(String raw, Stats s) {
        String[] p = raw.split("\\|", -1);
        if (p.length < 12 || !VERSION.equals(p[0])) return;
        try {
            s.firstSeen = Integer.parseInt(p[1]);
            s.lastSeen = Integer.parseInt(p[2]);
            s.linkMessages = Integer.parseInt(p[3]);
            s.suspiciousLinks = Integer.parseInt(p[4]);
            s.dangerousLinks = Integer.parseInt(p[5]);
            s.scamMessages = Integer.parseInt(p[6]);
            s.appFiles = Integer.parseInt(p[7]);
            s.firstPrivateMessageHadLink = "1".equals(p[8]);
            s.firstPrivateDate = Integer.parseInt(p[9]);
            for (String c : split(p[10])) s.riskyChats.add(Long.parseLong(c));
            for (String c : split(p[11])) s.counted.addLast(c);
        } catch (NumberFormatException ignore) {
            // A damaged record starts over rather than crashing the chat.
        }
    }

    private static String join(List<Object> items) {
        StringBuilder sb = new StringBuilder();
        for (Object o : items) {
            if (sb.length() > 0) sb.append(',');
            sb.append(o);
        }
        return sb.toString();
    }

    private static List<String> split(String s) {
        List<String> out = new ArrayList<>();
        if (s == null || s.isEmpty()) return out;
        for (String part : s.split(",")) if (!part.isEmpty()) out.add(part);
        return out;
    }

    /** "3 days", "5 months": how long ago, for the trust card. */
    public static String ago(int thenSeconds, long nowMillis) {
        if (thenSeconds <= 0) return null;
        long days = Math.max(0, (nowMillis / 1000L - thenSeconds) / 86400L);
        if (days < 1) return "today";
        if (days < 31) return days + (days == 1 ? " day ago" : " days ago");
        long months = days / 30;
        if (months < 12) return months + (months == 1 ? " month ago" : " months ago");
        long years = days / 365;
        return String.format(Locale.ROOT, "%d %s ago", years, years == 1 ? "year" : "years");
    }
}
