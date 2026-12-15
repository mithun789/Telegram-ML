package org.telegram.messenger.safety;

import android.content.Context;
import android.content.SharedPreferences;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.style.ForegroundColorSpan;
import android.util.LruCache;

import org.telegram.messenger.ApplicationLoader;
import org.telegram.messenger.LocaleController;
import org.telegram.messenger.MessageObject;
import org.telegram.messenger.MessagesController;
import org.telegram.messenger.R;
import org.telegram.messenger.UserConfig;
import org.telegram.tgnet.TLRPC;
import org.telegram.tgnet.tl.TL_keyboard;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Scam Shield: the Android side of the on-device checks.
 * <p>
 * Holds the settings, your private notes and blocklist, and a cache of message checks so the
 * badge under each message costs almost nothing while scrolling. Everything here stays on the
 * phone. Only the optional "Inspect link" and CAS check go online, and only when you tap them
 * or switch them on.
 */
public final class ScamShield {

    private static final String PREFS = "scam_shield";
    private static final String NOTES_PREFS = "scam_shield_notes";

    public static final String KEY_ENABLED = "enabled";
    public static final String KEY_BADGES = "badges";
    public static final String KEY_SCAN_TEXT = "scan_text";
    public static final String KEY_WARN_OPEN = "warn_open";
    public static final String KEY_STRANGER_CARD = "stranger_card";
    public static final String KEY_CAS = "cas";
    public static final String KEY_CAS_API_KEY = "cas_api_key";
    /** Set once you've read what "Inspect link" sends, so the explanation shows only once. */
    public static final String KEY_INSPECT_EXPLAINED = "inspect_explained";

    private static volatile ScamShield instance;

    public static ScamShield getInstance() {
        ScamShield local = instance;
        if (local == null) {
            synchronized (ScamShield.class) {
                local = instance;
                if (local == null) instance = local = new ScamShield();
            }
        }
        return local;
    }

    private final SharedPreferences prefs;
    private final SharedPreferences notes;
    private volatile LinkAnalyzer analyzer;
    private final BehaviorTracker behavior;
    private final LruCache<String, MessageCheck> cache = new LruCache<>(600);
    /** Links you chose to open anyway, so the warning doesn't show twice in a row. */
    private final Map<String, Long> openedAnyway = Collections.synchronizedMap(new java.util.HashMap<>());

    private ScamShield() {
        Context ctx = ApplicationLoader.applicationContext;
        prefs = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        notes = ctx.getSharedPreferences(NOTES_PREFS, Context.MODE_PRIVATE);
        final SharedPreferences behaviorPrefs = ctx.getSharedPreferences("scam_shield_behavior", Context.MODE_PRIVATE);
        behavior = new BehaviorTracker(new BehaviorTracker.Store() {
            @Override
            public String get(String key) {
                return behaviorPrefs.getString(key, null);
            }

            @Override
            public void put(String key, String value) {
                behaviorPrefs.edit().putString(key, value).apply();
            }

            @Override
            public void remove(String key) {
                behaviorPrefs.edit().remove(key).apply();
            }
        });
        rebuildAnalyzer();
    }

    // ---- Settings -------------------------------------------------------------------------

    public boolean isEnabled() {
        return prefs.getBoolean(KEY_ENABLED, true);
    }

    /** On-device checks default to on. Anything that goes online defaults to off. */
    public boolean get(String key) {
        if (!isEnabled() && !KEY_ENABLED.equals(key)) return false;
        boolean def = !KEY_CAS.equals(key) && !KEY_INSPECT_EXPLAINED.equals(key);
        return prefs.getBoolean(key, def);
    }

    public void set(String key, boolean value) {
        prefs.edit().putBoolean(key, value).apply();
        cache.evictAll();
    }

    public String getCasApiKey() {
        return prefs.getString(KEY_CAS_API_KEY, "");
    }

    public void setCasApiKey(String key) {
        prefs.edit().putString(KEY_CAS_API_KEY, key == null ? "" : key.trim()).apply();
    }

    // ---- Your private notes and blocklist -------------------------------------------------

    public TrustAnalyzer.MyMark getMark(long userId) {
        String v = notes.getString("mark_" + userId, null);
        if ("trusted".equals(v)) return TrustAnalyzer.MyMark.TRUSTED;
        if ("blocked".equals(v)) return TrustAnalyzer.MyMark.BLOCKED;
        return TrustAnalyzer.MyMark.NONE;
    }

    public void setMark(long userId, TrustAnalyzer.MyMark mark) {
        SharedPreferences.Editor e = notes.edit();
        if (mark == TrustAnalyzer.MyMark.NONE) e.remove("mark_" + userId);
        else e.putString("mark_" + userId, mark == TrustAnalyzer.MyMark.TRUSTED ? "trusted" : "blocked");
        e.apply();
        cache.evictAll();
    }

    public String getNote(long userId) {
        return notes.getString("note_" + userId, "");
    }

    public void setNote(long userId, String note) {
        if (note == null || note.trim().isEmpty()) notes.edit().remove("note_" + userId).apply();
        else notes.edit().putString("note_" + userId, note.trim()).apply();
    }

    public int getScamMessagesSeen(long userId) {
        return notes.getInt("scams_" + userId, 0);
    }

    private void countScamMessage(long userId, String messageKey) {
        if (userId <= 0) return;
        String seenKey = "seen_" + messageKey;
        if (notes.contains(seenKey)) return;
        notes.edit().putBoolean(seenKey, true).putInt("scams_" + userId, getScamMessagesSeen(userId) + 1).apply();
    }

    public Set<String> getBlockedSites() {
        return new HashSet<>(notes.getStringSet("blocked_sites", Collections.<String>emptySet()));
    }

    public void blockSite(String site, boolean blocked) {
        if (site == null || site.isEmpty()) return;
        Set<String> sites = getBlockedSites();
        if (blocked) sites.add(site.toLowerCase(Locale.ROOT));
        else sites.remove(site.toLowerCase(Locale.ROOT));
        notes.edit().putStringSet("blocked_sites", sites).apply();
        rebuildAnalyzer();
    }

    private void rebuildAnalyzer() {
        analyzer = new LinkAnalyzer(getBlockedSites());
        cache.evictAll();
    }

    public LinkAnalyzer analyzer() {
        return analyzer;
    }

    // ---- Opening links --------------------------------------------------------------------

    /** You chose "Open anyway": don't warn again about this link for a minute. */
    public void allowOnce(String url) {
        if (url != null) openedAnyway.put(url, System.currentTimeMillis() + 60_000L);
    }

    private boolean recentlyAllowed(String url) {
        Long until = openedAnyway.get(url);
        if (until == null) return false;
        if (until < System.currentTimeMillis()) {
            openedAnyway.remove(url);
            return false;
        }
        return true;
    }

    /** The report for a link that should be stopped with a warning before it opens, or null. */
    public LinkAnalyzer.Report warningFor(String url, String displayText) {
        if (!get(KEY_WARN_OPEN) || url == null || recentlyAllowed(url)) return null;
        int colon = url.indexOf(':');
        if (colon > 0 && colon < 12 && url.indexOf('.') > colon || colon > 0 && !url.contains("//") && colon < 12) {
            String scheme = url.substring(0, colon).toLowerCase(Locale.ROOT);
            if (!scheme.equals("http") && !scheme.equals("https") && !scheme.equals("intent") && !scheme.equals("javascript")) {
                return null; // tg:, mailto:, tel: and other in-app links aren't web pages
            }
        }
        LinkAnalyzer.Report r = analyzer.analyze(url, displayText);
        return r.verdict.isRisky() ? r : null;
    }

    // ---- Checking messages ----------------------------------------------------------------

    /** The result for one message: each link, the text check, and the overall verdict. */
    public static final class MessageCheck {
        public final List<LinkAnalyzer.Report> links;
        public final ScamTextAnalyzer.Report text;
        public final List<Finding> fileFindings;
        public final String fileName;
        public final Verdict verdict;
        public final TLRPC.WebPage webPage;

        MessageCheck(List<LinkAnalyzer.Report> links, ScamTextAnalyzer.Report text, List<Finding> fileFindings,
                     String fileName, Verdict verdict, TLRPC.WebPage webPage) {
            this.links = links;
            this.text = text;
            this.fileFindings = fileFindings;
            this.fileName = fileName;
            this.verdict = verdict;
            this.webPage = webPage;
        }

        public boolean hasLinks() {
            return !links.isEmpty();
        }

        /** Something worth showing a badge for: a link, a file, or a scam-like text. */
        public boolean worthABadge() {
            return hasLinks() || fileName != null && !fileFindings.isEmpty() || text != null && text.verdict.isRisky();
        }
    }

    private static final Pattern PLAIN_URL = Pattern.compile(
            "(?i)\\b((?:https?://|www\\.)[^\\s<>\"]+|[a-z0-9][a-z0-9-]{0,62}(?:\\.[a-z0-9-]{1,63})*\\.(?:com|net|org|io|me|app|xyz|top|lk|info|biz|ru|cc|co|link|click|live|site|online|shop)(?:/[^\\s<>\"]*)?)");

    /** Checks a message on the phone. Cached, so it's cheap to call while drawing. */
    public MessageCheck check(MessageObject message) {
        if (message == null || message.messageOwner == null || !isEnabled()) return null;
        TLRPC.Message owner = message.messageOwner;
        String key = message.currentAccount + "_" + message.getDialogId() + "_" + owner.id + "_" + owner.edit_date;
        MessageCheck cached = cache.get(key);
        if (cached != null) return cached;

        String text = owner.message == null ? "" : owner.message;
        Map<String, String> urls = new LinkedHashMap<>();
        if (owner.entities != null) {
            for (TLRPC.MessageEntity e : owner.entities) {
                if (e instanceof TLRPC.TL_messageEntityTextUrl && e.url != null) {
                    urls.put(e.url, substring(text, e.offset, e.length));
                } else if (e instanceof TLRPC.TL_messageEntityUrl) {
                    String u = substring(text, e.offset, e.length);
                    if (u != null) urls.put(u, null);
                }
            }
        }
        if (urls.isEmpty() && !text.isEmpty()) {
            Matcher m = PLAIN_URL.matcher(text);
            while (m.find() && urls.size() < 10) urls.put(trimPunctuation(m.group(1)), null);
        }
        TLRPC.MessageMedia media = MessageObject.getMedia(owner);
        TLRPC.WebPage webPage = media != null ? media.webpage : null;
        if (webPage != null && webPage.url != null && !urls.containsKey(webPage.url)) urls.put(webPage.url, null);
        boolean hasButtons = false;
        if (owner.reply_markup instanceof TLRPC.TL_replyInlineMarkup) {
            for (TL_keyboard.KeyboardInlineButtonRow row : ((TLRPC.TL_replyInlineMarkup) owner.reply_markup).rows) {
                for (TL_keyboard.KeyboardInlineButton button : row.buttons) {
                    @SuppressWarnings("deprecation") String u = button.getUrl();
                    if (u != null && (u.startsWith("http") || u.contains("."))) {
                        urls.put(u, button.getText());
                        hasButtons = true;
                    }
                }
            }
        }

        List<LinkAnalyzer.Report> reports = new ArrayList<>();
        Verdict verdict = null;
        LinkAnalyzer a = analyzer;
        for (Map.Entry<String, String> entry : urls.entrySet()) {
            LinkAnalyzer.Report r = a.analyze(entry.getKey(), entry.getValue());
            reports.add(r);
            verdict = Verdict.max(verdict, r.verdict);
        }

        String fileName = null;
        List<Finding> fileFindings = Collections.emptyList();
        if (message.getDocument() != null) {
            fileName = message.getDocumentName();
            fileFindings = LinkAnalyzer.checkFileName(fileName);
            if (!fileFindings.isEmpty()) verdict = Verdict.max(verdict, LinkAnalyzer.fileVerdict(fileName));
        }

        ScamTextAnalyzer.Report textReport = null;
        if (get(KEY_SCAN_TEXT) && !message.isOutOwner() && !text.isEmpty()) {
            textReport = ScamTextAnalyzer.analyze(text, !urls.isEmpty() || hasButtons);
            if (textReport.verdict.isRisky()) {
                verdict = Verdict.max(verdict, textReport.verdict);
                countScamMessage(message.getFromChatId(), key);
            }
        }
        if (verdict == null) verdict = Verdict.NO_RED_FLAGS;
        recordBehavior(message, reports, textReport, fileFindings);
        MessageCheck check = new MessageCheck(reports, textReport, fileFindings, fileName, verdict, webPage);
        cache.put(key, check);
        return check;
    }

    /**
     * The words shown next to a message's time, such as "⛔ Dangerous link". Null when there's
     * nothing to show. Shown without a tap, so you see it while scrolling.
     */
    public CharSequence timeBadge(MessageObject message) {
        if (!get(KEY_BADGES)) return null;
        MessageCheck c;
        try {
            c = check(message);
        } catch (Throwable t) {
            return null;
        }
        if (c == null || !c.worthABadge()) return null;
        String label;
        int color;
        boolean textOnly = !c.hasLinks() && (c.fileName == null || c.fileFindings.isEmpty());
        switch (c.verdict) {
            case DANGEROUS:
                label = LocaleController.getString(textOnly ? R.string.ScamShieldBadgeScam : R.string.ScamShieldBadgeDangerous);
                color = 0xFFE53935;
                break;
            case SUSPICIOUS:
                label = LocaleController.getString(textOnly ? R.string.ScamShieldBadgeMaybeScam : R.string.ScamShieldBadgeSuspicious);
                color = 0xFFF57C00;
                break;
            case TRUSTED:
                label = LocaleController.getString(R.string.ScamShieldBadgeTrusted);
                color = 0xFF2E7D32;
                break;
            default:
                label = LocaleController.getString(R.string.ScamShieldBadgeNoRedFlags);
                color = 0;
                break;
        }
        SpannableStringBuilder sb = new SpannableStringBuilder(label);
        if (color != 0) sb.setSpan(new ForegroundColorSpan(color), 0, sb.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        return sb;
    }

    // ---- People ----------------------------------------------------------------------------

    private void recordBehavior(MessageObject message, List<LinkAnalyzer.Report> reports,
                                ScamTextAnalyzer.Report text, List<Finding> fileFindings) {
        try {
            BehaviorTracker.Event e = new BehaviorTracker.Event();
            e.senderId = message.getFromChatId();
            e.chatId = message.getDialogId();
            e.messageId = message.getId();
            e.date = message.messageOwner.date;
            e.privateChat = e.chatId > 0;
            e.outgoing = message.isOutOwner();
            e.links = reports.size();
            for (LinkAnalyzer.Report r : reports) {
                if (r.verdict == Verdict.DANGEROUS) e.dangerousLinks++;
                else if (r.verdict == Verdict.SUSPICIOUS) e.suspiciousLinks++;
            }
            e.scamText = text != null && text.verdict.isRisky();
            e.appFile = fileFindings != null && !fileFindings.isEmpty();
            behavior.record(e);
        } catch (Throwable ignore) {
            // Behavior tracking must never break showing a message.
        }
    }

    /** Forgets what this phone recorded about how someone behaved. */
    public void forgetBehavior(long userId) {
        behavior.forget(userId);
    }

    /** Builds the input for a trust card from what the app already knows about the user. */
    public TrustAnalyzer.Input trustInput(int account, TLRPC.User user, Boolean casBanned) {
        TrustAnalyzer.Input in = new TrustAnalyzer.Input();
        if (user == null) return in;
        in.userId = user.id;
        in.self = user.self || user.id == UserConfig.getInstance(account).getClientUserId();
        in.bot = user.bot;
        in.deleted = user.deleted;
        in.contact = user.contact;
        in.mutualContact = user.mutual_contact;
        in.verified = user.verified;
        in.scam = user.scam;
        in.fake = user.fake;
        in.support = user.support;
        in.premium = user.premium;
        in.hasPhoto = user.photo != null && !(user.photo instanceof TLRPC.TL_userProfilePhotoEmpty);
        in.hasUsername = user.username != null && !user.username.isEmpty() || user.usernames != null && !user.usernames.isEmpty();
        TLRPC.UserFull full = MessagesController.getInstance(account).getUserFull(user.id);
        in.commonChats = full != null ? full.common_chats_count : -1;
        in.casBanned = casBanned;
        in.myMark = getMark(user.id);
        in.myNote = getNote(user.id);
        in.scamMessagesSeen = getScamMessagesSeen(user.id);
        BehaviorTracker.Stats stats = behavior.get(user.id);
        in.behavior = stats.isEmpty() ? null : stats;
        return in;
    }

    private static String substring(String text, int offset, int length) {
        if (text == null || offset < 0 || length <= 0 || offset + length > text.length()) return null;
        return text.substring(offset, offset + length);
    }

    private static String trimPunctuation(String url) {
        while (!url.isEmpty() && ".,;:!?)]}'\"".indexOf(url.charAt(url.length() - 1)) >= 0) {
            url = url.substring(0, url.length() - 1);
        }
        return url;
    }
}
