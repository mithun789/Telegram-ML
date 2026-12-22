package org.telegram.messenger.safety;

import java.net.IDN;
import java.net.URI;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Checks a link on the phone, without opening it and without sending it anywhere.
 * <p>
 * It looks for the tricks scam links use: look-alike letters (paypa1, telegrarn), letters from other
 * alphabets (punycode, xn--), a famous name on someone else's site, hidden parts before "@", short links
 * that hide the destination, raw IP addresses, app downloads, and link text that shows one site but opens another.
 * <p>
 * Pure Java, so it can be unit tested off the device.
 */
public final class LinkAnalyzer {

    /** Brand name -> its real domains. Edit this list to protect more sites. */
    static final Map<String, String[]> BRANDS = new HashMap<>();

    static {
        BRANDS.put("telegram", new String[]{"telegram.org", "t.me", "telegram.me", "telegra.ph", "telesco.pe", "telegram.dog", "cdn-telegram.org"});
        BRANDS.put("fragment", new String[]{"fragment.com"});
        BRANDS.put("paypal", new String[]{"paypal.com", "paypal.me"});
        BRANDS.put("google", new String[]{"google.com", "google.lk", "google.co.uk", "google.co.in", "goo.gl", "youtube.com", "gmail.com", "googleusercontent.com", "googleapis.com"});
        BRANDS.put("gmail", new String[]{"gmail.com", "google.com"});
        BRANDS.put("youtube", new String[]{"youtube.com", "youtu.be"});
        BRANDS.put("facebook", new String[]{"facebook.com", "fb.com", "fb.me", "messenger.com"});
        BRANDS.put("instagram", new String[]{"instagram.com"});
        BRANDS.put("whatsapp", new String[]{"whatsapp.com", "wa.me"});
        BRANDS.put("apple", new String[]{"apple.com", "icloud.com"});
        BRANDS.put("icloud", new String[]{"icloud.com", "apple.com"});
        BRANDS.put("microsoft", new String[]{"microsoft.com", "live.com", "office.com", "outlook.com", "microsoftonline.com"});
        BRANDS.put("outlook", new String[]{"outlook.com", "live.com", "microsoft.com"});
        BRANDS.put("amazon", new String[]{"amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "amazon.ca", "amazon.co.jp", "amazon.com.au"});
        BRANDS.put("netflix", new String[]{"netflix.com"});
        BRANDS.put("discord", new String[]{"discord.com", "discord.gg", "discordapp.com", "discordapp.net"});
        BRANDS.put("steam", new String[]{"steampowered.com", "steamcommunity.com"});
        BRANDS.put("steamcommunity", new String[]{"steamcommunity.com"});
        BRANDS.put("steampowered", new String[]{"steampowered.com"});
        BRANDS.put("epicgames", new String[]{"epicgames.com"});
        BRANDS.put("roblox", new String[]{"roblox.com"});
        BRANDS.put("unity", new String[]{"unity.com", "unity3d.com"});
        BRANDS.put("github", new String[]{"github.com", "githubusercontent.com"});
        BRANDS.put("binance", new String[]{"binance.com"});
        BRANDS.put("coinbase", new String[]{"coinbase.com"});
        BRANDS.put("metamask", new String[]{"metamask.io"});
        BRANDS.put("trustwallet", new String[]{"trustwallet.com"});
        BRANDS.put("tonkeeper", new String[]{"tonkeeper.com"});
        BRANDS.put("tiktok", new String[]{"tiktok.com"});
        BRANDS.put("twitter", new String[]{"twitter.com", "x.com"});
        // Sri Lanka
        BRANDS.put("combank", new String[]{"combank.lk"});
        BRANDS.put("sampath", new String[]{"sampath.lk"});
        BRANDS.put("dialog", new String[]{"dialog.lk"});
        BRANDS.put("daraz", new String[]{"daraz.lk"});
        BRANDS.put("peoplesbank", new String[]{"peoplesbank.lk"});
    }

    /** Telegram usernames that really belong to Telegram. Other names that sound official are flagged. */
    static final Set<String> OFFICIAL_TELEGRAM_USERNAMES = new HashSet<>(java.util.Arrays.asList(
            "telegram", "durov", "premium", "telegramtips", "botfather", "spambot", "stickers", "notoscam"
    ));

    static final Set<String> SHORTENERS = new HashSet<>(java.util.Arrays.asList(
            "bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy", "ow.ly", "shorturl.at", "tiny.cc",
            "rebrand.ly", "s.id", "v.gd", "bit.do", "t.ly", "shorte.st", "adf.ly", "lnkd.in", "buff.ly",
            "bl.ink", "short.io", "tiny.one", "u.to", "qr.ae", "surl.li", "clck.ru"
    ));

    /** Endings that cost little and are used a lot by scam sites. A weak signal on its own. */
    static final Set<String> CHEAP_TLDS = new HashSet<>(java.util.Arrays.asList(
            "top", "xyz", "click", "country", "gq", "tk", "ml", "cf", "ga", "work", "rest", "cam", "icu",
            "lol", "sbs", "cfd", "bond", "buzz", "monster", "quest", "support", "live", "shop", "online", "site"
    ));

    /** Endings that look like file names, so "invoice.zip" can be a website. */
    static final Set<String> FILE_LIKE_TLDS = new HashSet<>(java.util.Arrays.asList("zip", "mov"));

    /** Free hosting where anyone can make a site in a minute. The site owner is the first label. */
    static final Set<String> FREE_HOSTING = new HashSet<>(java.util.Arrays.asList(
            "github.io", "netlify.app", "vercel.app", "web.app", "firebaseapp.com", "pages.dev", "workers.dev",
            "blogspot.com", "herokuapp.com", "glitch.me", "weebly.com", "wixsite.com", "000webhostapp.com",
            "ngrok.io", "ngrok-free.app", "trycloudflare.com", "framer.website", "webflow.io", "carrd.co",
            "sites.google.com", "forms.gle", "duckdns.org"
    ));

    /** Two-part endings, so that "bank.com.lk" is read as one site. */
    static final Set<String> TWO_PART_SUFFIXES = new HashSet<>(java.util.Arrays.asList(
            "com.lk", "org.lk", "edu.lk", "gov.lk", "ac.lk", "net.lk", "co.uk", "org.uk", "ac.uk", "gov.uk",
            "com.au", "net.au", "co.in", "com.sg", "co.jp", "com.br", "co.za", "co.id", "com.my", "com.pk",
            "co.nz", "com.tr", "com.mx", "com.cn", "com.hk", "co.kr"
    ));

    static final Set<String> APP_EXTENSIONS = new HashSet<>(java.util.Arrays.asList("apk", "xapk", "apks", "apkm", "aab"));
    static final Set<String> PROGRAM_EXTENSIONS = new HashSet<>(java.util.Arrays.asList(
            "exe", "scr", "bat", "cmd", "msi", "jar", "vbs", "ps1", "js", "hta", "com", "pif", "dmg", "pkg", "sh"
    ));
    static final Set<String> DECOY_EXTENSIONS = new HashSet<>(java.util.Arrays.asList(
            "pdf", "doc", "docx", "xls", "xlsx", "jpg", "jpeg", "png", "gif", "mp4", "mp3", "txt", "zip", "rar"
    ));

    /** Ordinary words that are one letter away from a brand, so they aren't flagged as look-alikes. */
    static final Set<String> NEAR_MATCH_EXCEPTIONS = new HashSet<>(java.util.Arrays.asList(
            "finance", "fragments", "dialogs", "outlooks", "applet"
    ));

    static final String[] BAIT_WORDS = {
            "login", "signin", "sign-in", "verify", "verification", "account", "secure", "update", "wallet",
            "seed", "recovery", "airdrop", "claim", "giveaway", "bonus", "reward", "gift", "prize", "unlock",
            "password", "suspend", "confirm", "kyc", "free"
    };

    static final String[] OFFICIAL_SOUNDING = {
            "telegram", "support", "admin", "official", "verify", "security", "helpdesk", "service", "moderator", "premium"
    };

    private static final Pattern IPV4 = Pattern.compile("^\\d{1,3}(\\.\\d{1,3}){3}$");
    private static final Pattern DOMAIN_IN_TEXT = Pattern.compile(
            "(?i)(?:https?://)?((?:[\\p{L}\\p{N}](?:[\\p{L}\\p{N}-]{0,62})\\.)+(?:xn--[a-z0-9-]+|[\\p{L}]{2,63}))");

    private final Set<String> blockedDomains;

    public LinkAnalyzer() {
        this(Collections.<String>emptySet());
    }

    /** @param blockedDomains sites the user blocked on this phone. */
    public LinkAnalyzer(Collection<String> blockedDomains) {
        Set<String> set = new HashSet<>();
        if (blockedDomains != null) {
            for (String d : blockedDomains) {
                if (d != null && !d.trim().isEmpty()) set.add(d.trim().toLowerCase(Locale.ROOT));
            }
        }
        this.blockedDomains = set;
    }

    /** What the check found about one link. */
    public static final class Report {
        public final String url;
        /** The host the link really opens, in readable letters (punycode decoded). */
        public final String host;
        /** The site that owns the host, for example "evil.net" for "paypal.com.evil.net". */
        public final String site;
        public final int score;
        public final Verdict verdict;
        public final List<Finding> findings;
        /** The famous site this link seems to copy, or null. */
        public final String imitates;
        /** The file name at the end of the link, if it looks like a download. */
        public final String fileName;
        public final boolean shortLink;

        Report(String url, String host, String site, int score, Verdict verdict, List<Finding> findings,
               String imitates, String fileName, boolean shortLink) {
            this.url = url;
            this.host = host;
            this.site = site;
            this.score = score;
            this.verdict = verdict;
            this.findings = Collections.unmodifiableList(findings);
            this.imitates = imitates;
            this.fileName = fileName;
            this.shortLink = shortLink;
        }

        public boolean has(String code) {
            for (Finding f : findings) if (f.code.equals(code)) return true;
            return false;
        }
    }

    public Report analyze(String url) {
        return analyze(url, null);
    }

    /**
     * @param url         the address the link really opens
     * @param displayText the words shown for the link in the message, or null
     */
    public Report analyze(String url, String displayText) {
        List<Finding> findings = new ArrayList<>();
        String raw = url == null ? "" : url.trim();
        if (raw.isEmpty()) {
            findings.add(new Finding("empty", 0, "Empty link."));
            return new Report(raw, "", "", 0, Verdict.NO_RED_FLAGS, findings, null, null, false);
        }

        String lower = raw.toLowerCase(Locale.ROOT);
        String scheme = null;
        int colon = lower.indexOf(':');
        if (colon > 0 && lower.substring(0, colon).matches("[a-z][a-z0-9+.-]*")) {
            boolean hostPort = lower.indexOf("://") != colon && lower.substring(colon + 1).matches("\\d+(/.*)?");
            if (!hostPort) scheme = lower.substring(0, colon);
        }
        if (scheme != null) {
            switch (scheme) {
                case "javascript":
                case "data":
                case "vbscript":
                case "file":
                    findings.add(new Finding("script_scheme", 90, "This link runs code or opens a file instead of a website."));
                    return finish(raw, "", "", findings, null, null, false, false);
                case "intent":
                    findings.add(new Finding("intent_scheme", 40, "This link tries to open another app on your phone."));
                    return finish(raw, "", "", findings, null, null, false, false);
                case "tg":
                case "mailto":
                case "tel":
                    return finish(raw, "", "", findings, null, null, false, false);
                default:
                    break;
            }
        }
        String withScheme = scheme == null ? "http://" + raw : raw;

        URI uri;
        try {
            uri = new URI(withScheme.replace(" ", "%20"));
        } catch (Exception e) {
            uri = null;
        }
        if (uri == null || uri.getRawAuthority() == null) {
            findings.add(new Finding("unparsable", 20, "The address is broken or unusual, so it couldn't be fully checked."));
            return finish(raw, "", "", findings, null, null, false, false);
        }

        if ("http".equals(scheme)) {
            findings.add(new Finding("no_https", 8, "The connection isn't encrypted (http, not https)."));
        }

        String authority = uri.getRawAuthority();
        String userInfo = null;
        int at = authority.lastIndexOf('@');
        if (at >= 0) {
            userInfo = authority.substring(0, at);
            authority = authority.substring(at + 1);
        }
        String hostAscii = authority;
        if (hostAscii.startsWith("[")) {
            int end = hostAscii.indexOf(']');
            hostAscii = end > 0 ? hostAscii.substring(1, end) : hostAscii;
        } else {
            int portIdx = hostAscii.lastIndexOf(':');
            if (portIdx >= 0) hostAscii = hostAscii.substring(0, portIdx);
        }
        hostAscii = hostAscii.toLowerCase(Locale.ROOT);
        while (hostAscii.endsWith(".")) hostAscii = hostAscii.substring(0, hostAscii.length() - 1);

        String hostUnicode;
        try {
            hostUnicode = IDN.toUnicode(hostAscii, IDN.ALLOW_UNASSIGNED);
        } catch (Exception e) {
            hostUnicode = hostAscii;
        }
        try {
            if (!isAscii(hostAscii)) hostAscii = IDN.toASCII(hostAscii, IDN.ALLOW_UNASSIGNED).toLowerCase(Locale.ROOT);
        } catch (Exception ignore) {
        }

        if (userInfo != null && !userInfo.isEmpty()) {
            findings.add(new Finding("userinfo", 65, "The part before \"@\" is a trick. The link really opens " + hostUnicode + "."));
        }

        boolean ip = IPV4.matcher(hostAscii).matches() || hostAscii.contains(":");
        if (ip) {
            findings.add(new Finding("ip_host", 35, "The link uses a number address instead of a site name."));
        }

        String site = ip ? hostAscii : registrableDomain(hostAscii);
        String siteUnicode = ip ? hostUnicode : registrableDomain(hostUnicode);

        if (blockedDomains.contains(site) || blockedDomains.contains(siteUnicode) || blockedDomains.contains(hostAscii)) {
            findings.add(new Finding("user_blocked", 100, "You blocked this site on this phone."));
        }

        String imitates = null;
        boolean trusted = !ip && isOfficialSite(site);

        // Letters from other alphabets.
        if (!ip && (hostAscii.contains("xn--") || !isAscii(hostUnicode))) {
            boolean mixed = false;
            for (String label : hostUnicode.split("\\.")) {
                if (scriptsIn(label) > 1) {
                    mixed = true;
                    break;
                }
            }
            if (mixed) {
                findings.add(new Finding("mixed_scripts", 75, "The name mixes letters from different alphabets, a common trick to copy a real site."));
            } else {
                findings.add(new Finding("punycode", 15, "The name uses non-English letters (" + hostUnicode + ")."));
            }
        }

        if (!ip && !trusted) {
            imitates = checkLookalike(hostUnicode, siteUnicode, findings);
        }

        if (!ip) {
            String tld = site.contains(".") ? site.substring(site.lastIndexOf('.') + 1) : site;
            if (FILE_LIKE_TLDS.contains(tld)) {
                findings.add(new Finding("file_tld", 25, "The site name ends in ." + tld + ", which looks like a file but is a website."));
            } else if (CHEAP_TLDS.contains(tld) && !trusted) {
                findings.add(new Finding("cheap_tld", 12, "The site ends in ." + tld + ", an ending scam sites often use."));
            }
            for (String host : FREE_HOSTING) {
                if (hostAscii.endsWith("." + host)) {
                    findings.add(new Finding("free_hosting", 10, "The site is on free hosting, where anyone can make a page in minutes."));
                    break;
                }
            }
            String[] labels = hostAscii.split("\\.");
            int hyphens = countChar(hostAscii, '-');
            if (labels.length > 4 || hostAscii.length() > 45 || hyphens >= 4) {
                findings.add(new Finding("long_host", 10, "The site name is unusually long or complicated."));
            }
        }

        boolean shortLink = SHORTENERS.contains(site) || SHORTENERS.contains(hostAscii);
        if (shortLink) {
            findings.add(new Finding("short_link", 25, "A short link hides where it really goes."));
        }

        String path = uri.getRawPath() == null ? "" : decode(uri.getRawPath());
        String query = uri.getRawQuery() == null ? "" : decode(uri.getRawQuery());

        if (!trusted && !ip) {
            String lowerAll = (hostUnicode + " " + path + " " + query).toLowerCase(Locale.ROOT);
            int bait = 0;
            List<String> words = new ArrayList<>();
            for (String w : BAIT_WORDS) {
                if (lowerAll.contains(w)) {
                    bait++;
                    words.add(w);
                    if (bait >= 3) break;
                }
            }
            if (bait > 0) {
                findings.add(new Finding("bait_words", Math.min(24, bait * 8), "The address uses bait words: " + String.join(", ", words) + "."));
            }
        }

        // Telegram usernames that sound official.
        if (site.equals("t.me") || site.equals("telegram.me") || site.equals("telegram.dog")) {
            String user = path.startsWith("/") ? path.substring(1) : path;
            int slash = user.indexOf('/');
            if (slash >= 0) user = user.substring(0, slash);
            if (user.startsWith("s/")) user = user.substring(2);
            String userLower = user.toLowerCase(Locale.ROOT);
            if (!userLower.isEmpty() && !userLower.startsWith("+") && !userLower.equals("joinchat")
                    && !OFFICIAL_TELEGRAM_USERNAMES.contains(userLower)) {
                for (String w : OFFICIAL_SOUNDING) {
                    if (userLower.contains(w)) {
                        findings.add(new Finding("fake_official_username", 45,
                                "@" + user + " sounds official, but it isn't one of Telegram's own accounts. Telegram support never messages you first."));
                        break;
                    }
                }
            }
        }

        // Downloads.
        String fileName = null;
        String lastSegment = path;
        int lastSlash = lastSegment.lastIndexOf('/');
        if (lastSlash >= 0) lastSegment = lastSegment.substring(lastSlash + 1);
        if (lastSegment.contains(".")) {
            fileName = lastSegment;
            checkFileName(lastSegment, findings);
            if (!hasFileFinding(findings)) fileName = null;
        }

        // Link text that shows a different site.
        if (displayText != null && !displayText.trim().isEmpty()) {
            Matcher m = DOMAIN_IN_TEXT.matcher(displayText.trim());
            if (m.find()) {
                String shownHost = m.group(1).toLowerCase(Locale.ROOT);
                String shownAscii = shownHost;
                try {
                    shownAscii = IDN.toASCII(shownHost, IDN.ALLOW_UNASSIGNED).toLowerCase(Locale.ROOT);
                } catch (Exception ignore) {
                }
                String shownSite = registrableDomain(shownAscii);
                if (looksLikeRealDomain(shownSite) && !shownSite.equals(site)) {
                    findings.add(new Finding("text_mismatch", 65,
                            "The link text shows " + shownHost + " but it really opens " + hostUnicode + "."));
                }
            }
        }

        return finish(raw, hostUnicode, siteUnicode, findings, imitates, fileName, shortLink, trusted);
    }

    /** Checks a file name, for example from an attachment, for app installers and double extensions. */
    public static List<Finding> checkFileName(String fileName) {
        List<Finding> findings = new ArrayList<>();
        checkFileName(fileName, findings);
        return findings;
    }

    /** Verdict for a file name alone. */
    public static Verdict fileVerdict(String fileName) {
        int score = 0;
        for (Finding f : checkFileName(fileName)) score += f.weight;
        return Verdict.fromScore(score, false);
    }

    private static void checkFileName(String name, List<Finding> findings) {
        if (name == null) return;
        String lower = name.toLowerCase(Locale.ROOT).trim();
        String[] parts = lower.split("\\.");
        if (parts.length < 2) return;
        String ext = parts[parts.length - 1];
        String before = parts.length >= 3 ? parts[parts.length - 2] : null;
        boolean app = APP_EXTENSIONS.contains(ext);
        boolean program = PROGRAM_EXTENSIONS.contains(ext);
        if ((app || program) && before != null && DECOY_EXTENSIONS.contains(before)) {
            findings.add(new Finding("double_extension", 70,
                    "\"" + name + "\" pretends to be a ." + before + " file but is really a ." + ext + " program."));
        } else if (app) {
            findings.add(new Finding("app_download", 30, "This installs an Android app. Only install apps from sources you trust."));
        } else if (program) {
            findings.add(new Finding("program_download", 35, "This is a program file (." + ext + "), not a document."));
        }
    }

    private static boolean hasFileFinding(List<Finding> findings) {
        for (Finding f : findings) {
            if (f.code.equals("double_extension") || f.code.equals("app_download") || f.code.equals("program_download")) return true;
        }
        return false;
    }

    private Report finish(String raw, String host, String site, List<Finding> findings, String imitates,
                          String fileName, boolean shortLink, boolean trusted) {
        int score = 0;
        for (Finding f : findings) score += f.weight;
        score = Math.min(100, score);
        Verdict verdict = Verdict.fromScore(score, trusted);
        return new Report(raw, host, site, score, verdict, findings, imitates, fileName, shortLink);
    }

    /** Looks for a famous name or a look-alike of it on a site that isn't theirs. Returns the brand, or null. */
    private static String checkLookalike(String hostUnicode, String siteUnicode, List<Finding> findings) {
        String siteLabel = siteUnicode.contains(".") ? siteUnicode.substring(0, siteUnicode.lastIndexOf('.')) : siteUnicode;
        // "bank.com.lk" -> "bank"
        int dot = siteLabel.indexOf('.');
        if (dot >= 0) siteLabel = siteLabel.substring(0, dot);
        String siteSkeleton = skeleton(siteLabel);

        for (Map.Entry<String, String[]> brand : BRANDS.entrySet()) {
            String name = brand.getKey();
            String officialList = String.join(", ", brand.getValue());
            String nameSkeleton = skeleton(name);

            if (siteLabel.equals(name)) {
                findings.add(new Finding("brand_other_ending", 45,
                        "This uses the name " + capitalize(name) + " with a different ending. The real site is " + officialList + "."));
                return name;
            }
            if (siteSkeleton.equals(nameSkeleton)) {
                findings.add(new Finding("lookalike", 75,
                        "\"" + siteUnicode + "\" is made to look like " + capitalize(name) + ". The real site is " + officialList + "."));
                return name;
            }
            if (name.length() >= 6 && !NEAR_MATCH_EXCEPTIONS.contains(siteLabel) && Math.abs(siteSkeleton.length() - nameSkeleton.length()) <= 1
                    && editDistance(siteSkeleton, nameSkeleton) == 1) {
                findings.add(new Finding("near_lookalike", 50,
                        "\"" + siteUnicode + "\" is one letter away from " + capitalize(name) + ". The real site is " + officialList + "."));
                return name;
            }
        }

        // A famous name used inside someone else's address: paypal.com.secure-login.net, telegram-premium.xyz
        String hostLower = hostUnicode.toLowerCase(Locale.ROOT);
        String sub = hostLower.endsWith(siteUnicode) ? hostLower.substring(0, hostLower.length() - siteUnicode.length()) : "";
        for (Map.Entry<String, String[]> brand : BRANDS.entrySet()) {
            String name = brand.getKey();
            for (String official : brand.getValue()) {
                if (!sub.isEmpty() && (sub.startsWith(official + ".") || sub.contains("." + official + "."))) {
                    findings.add(new Finding("brand_in_subdomain", 60,
                            "The address starts with " + official + " to look real, but the site is really " + siteUnicode + "."));
                    return name;
                }
            }
        }
        for (String token : hostLower.split("[.\\-_]")) {
            if (token.isEmpty()) continue;
            for (Map.Entry<String, String[]> brand : BRANDS.entrySet()) {
                String name = brand.getKey();
                boolean hit = token.equals(name)
                        || (name.length() >= 6 && (token.startsWith(name) || token.endsWith(name)))
                        || (name.length() >= 5 && skeleton(token).equals(skeleton(name)));
                if (hit) {
                    findings.add(new Finding("brand_name_used", 40,
                            "The address uses the name " + capitalize(name) + ", but it isn't " + capitalize(name) + "'s site ("
                                    + String.join(", ", brand.getValue()) + ")."));
                    return name;
                }
            }
        }
        return null;
    }

    /** True when the site (registrable domain) belongs to one of the protected brands. */
    public static boolean isOfficialSite(String site) {
        if (site == null) return false;
        for (String[] domains : BRANDS.values()) {
            for (String d : domains) if (d.equals(site)) return true;
        }
        return false;
    }

    /** The part of a host name that someone registers: "a.b.evil.net" -> "evil.net", "x.bank.com.lk" -> "bank.com.lk". */
    public static String registrableDomain(String host) {
        if (host == null) return "";
        String h = host.toLowerCase(Locale.ROOT);
        while (h.endsWith(".")) h = h.substring(0, h.length() - 1);
        String[] labels = h.split("\\.");
        if (labels.length <= 2) return h;
        for (String free : FREE_HOSTING) {
            if (h.endsWith("." + free)) {
                int freeLabels = free.split("\\.").length;
                return lastLabels(labels, freeLabels + 1);
            }
        }
        String lastTwo = lastLabels(labels, 2);
        if (TWO_PART_SUFFIXES.contains(lastTwo)) return lastLabels(labels, 3);
        return lastTwo;
    }

    private static String lastLabels(String[] labels, int n) {
        n = Math.min(n, labels.length);
        StringBuilder sb = new StringBuilder();
        for (int i = labels.length - n; i < labels.length; i++) {
            if (sb.length() > 0) sb.append('.');
            sb.append(labels[i]);
        }
        return sb.toString();
    }

    private static boolean looksLikeRealDomain(String site) {
        int dot = site.lastIndexOf('.');
        if (dot <= 0 || dot == site.length() - 1) return false;
        String tld = site.substring(dot + 1);
        // Avoid treating words like "file.txt" or "v1.2" as sites.
        if (tld.matches("\\d+")) return false;
        return !DECOY_EXTENSIONS.contains(tld) && !PROGRAM_EXTENSIONS.contains(tld) && !APP_EXTENSIONS.contains(tld);
    }

    /** Maps look-alike characters to the plain letters they imitate, so "pаypa1" and "paypal" match. */
    static String skeleton(String s) {
        StringBuilder sb = new StringBuilder();
        String lower = s.toLowerCase(Locale.ROOT);
        for (int i = 0; i < lower.length(); i++) {
            char c = lower.charAt(i);
            Character mapped = CONFUSABLES.get(c);
            if (mapped != null) c = mapped;
            if (c == '-' || c == '_' || c == '.') continue;
            sb.append(c);
        }
        String out = sb.toString();
        out = out.replace("rn", "m").replace("vv", "w").replace("cl", "d").replace('i', 'l');
        return out;
    }

    private static final Map<Character, Character> CONFUSABLES = new HashMap<>();

    static {
        char[][] pairs = {
                {'0', 'o'}, {'1', 'l'}, {'3', 'e'}, {'4', 'a'}, {'5', 's'}, {'7', 't'}, {'8', 'b'}, {'9', 'g'},
                {'$', 's'}, {'@', 'a'}, {'|', 'l'},
                // Cyrillic
                {'а', 'a'}, {'в', 'b'}, {'е', 'e'}, {'ё', 'e'}, {'к', 'k'}, {'м', 'm'}, {'н', 'h'}, {'о', 'o'}, {'р', 'p'},
                {'с', 'c'}, {'т', 't'}, {'у', 'y'}, {'х', 'x'}, {'і', 'i'}, {'ј', 'j'}, {'ѕ', 's'}, {'ԁ', 'd'}, {'ӏ', 'l'},
                {'ԛ', 'q'}, {'ԝ', 'w'}, {'ɡ', 'g'},
                // Greek
                {'α', 'a'}, {'ο', 'o'}, {'ρ', 'p'}, {'ν', 'v'}, {'τ', 't'}, {'ι', 'i'}, {'κ', 'k'}, {'ε', 'e'}, {'υ', 'u'},
                // Latin look-alikes with marks
                {'á', 'a'}, {'à', 'a'}, {'â', 'a'}, {'ä', 'a'}, {'é', 'e'}, {'è', 'e'}, {'ê', 'e'}, {'í', 'i'}, {'ì', 'i'},
                {'ó', 'o'}, {'ò', 'o'}, {'ö', 'o'}, {'ô', 'o'}, {'ú', 'u'}, {'ü', 'u'}, {'ı', 'i'}, {'ł', 'l'}, {'ñ', 'n'}
        };
        for (char[] p : pairs) CONFUSABLES.put(p[0], p[1]);
    }

    private static int scriptsIn(String label) {
        Set<Character.UnicodeScript> scripts = new LinkedHashSet<>();
        for (int i = 0; i < label.length(); ) {
            int cp = label.codePointAt(i);
            i += Character.charCount(cp);
            Character.UnicodeScript script;
            try {
                script = Character.UnicodeScript.of(cp);
            } catch (Exception e) {
                continue;
            }
            if (script == Character.UnicodeScript.COMMON || script == Character.UnicodeScript.INHERITED) continue;
            scripts.add(script);
        }
        return scripts.size();
    }

    static int editDistance(String a, String b) {
        int[] prev = new int[b.length() + 1];
        int[] cur = new int[b.length() + 1];
        for (int j = 0; j <= b.length(); j++) prev[j] = j;
        for (int i = 1; i <= a.length(); i++) {
            cur[0] = i;
            for (int j = 1; j <= b.length(); j++) {
                int cost = a.charAt(i - 1) == b.charAt(j - 1) ? 0 : 1;
                cur[j] = Math.min(Math.min(cur[j - 1] + 1, prev[j] + 1), prev[j - 1] + cost);
            }
            int[] t = prev;
            prev = cur;
            cur = t;
        }
        return prev[b.length()];
    }

    private static boolean isAscii(String s) {
        for (int i = 0; i < s.length(); i++) if (s.charAt(i) > 127) return false;
        return true;
    }

    private static int countChar(String s, char c) {
        int n = 0;
        for (int i = 0; i < s.length(); i++) if (s.charAt(i) == c) n++;
        return n;
    }

    private static String decode(String s) {
        try {
            return java.net.URLDecoder.decode(s.replace("+", "%2B"), "UTF-8");
        } catch (Exception e) {
            return s;
        }
    }

    private static String capitalize(String s) {
        if (s == null || s.isEmpty()) return s;
        return Character.toUpperCase(s.charAt(0)) + s.substring(1);
    }
}
