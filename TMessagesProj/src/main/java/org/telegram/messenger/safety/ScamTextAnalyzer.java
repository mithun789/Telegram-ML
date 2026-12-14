package org.telegram.messenger.safety;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Reads a message's text on the phone and looks for the patterns scams use: fake giveaways,
 * crypto "doubling", "verify your account" threats, requests for login codes, urgent payments,
 * fake Telegram support, and "earn money for easy tasks" offers.
 * <p>
 * Nothing leaves the phone and nothing is stored. Pure Java, so it can be unit tested.
 */
public final class ScamTextAnalyzer {

    private static final class Rule {
        final String code;
        final int weight;
        final Pattern pattern;
        final String message;

        Rule(String code, int weight, String regex, String message) {
            this.code = code;
            this.weight = weight;
            this.pattern = Pattern.compile(regex, Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE | Pattern.DOTALL);
            this.message = message;
        }
    }

    private static final List<Rule> RULES = new ArrayList<>();

    static {
        // Asking for the login code or passwords: the most common way Telegram accounts are stolen.
        RULES.add(new Rule("asks_for_code", 70,
                "(send|share|give|tell|forward|type)\\b.{0,30}\\b(the |your |me the |me your )?(login |verification |sms |telegram |6[- ]digit |5[- ]digit )?(code|otp|pin|password|2fa|cvv|seed phrase|recovery phrase|private key)\\b"
                        + "|\\bcode (you|u) (just )?(got|received)\\b|\\bscreenshot of (the|your) code\\b",
                "Asks for a login code, password or seed phrase. Never share these with anyone, not even \"Telegram support\"."));
        RULES.add(new Rule("account_threat", 45,
                "\\b(your )?(account|profile|number|wallet)\\b.{0,40}\\b(will be|has been|is being|is going to be)\\b.{0,20}\\b(suspended|blocked|banned|deleted|disabled|restricted|locked|frozen|terminated)\\b",
                "Threatens that your account will be blocked or deleted, to rush you."));
        RULES.add(new Rule("verify_account", 35,
                "\\b(verify|confirm|validate|re-?activate|unlock)\\b.{0,25}\\b(your )?(account|identity|profile|wallet|number)\\b",
                "Asks you to \"verify\" or \"unlock\" your account through a link or a person."));
        RULES.add(new Rule("fake_support", 40,
                "\\b(telegram|tg)\\b.{0,15}\\b(support|security|team|admin|administration|moderation|service|official)\\b|\\bofficial (telegram|tg)\\b",
                "Claims to be Telegram staff. Telegram support never messages you first, except the verified @Telegram account."));
        RULES.add(new Rule("crypto_doubling", 65,
                "\\b(double|doubling|2x|x2|triple|multiply)\\b.{0,40}\\b(btc|bitcoin|eth|ethereum|usdt|ton|crypto|coins?|money|investment|deposit)\\b"
                        + "|\\b(send|deposit|transfer)\\b.{0,40}\\b(btc|bitcoin|eth|usdt|ton|crypto)\\b.{0,60}\\b(back|return|receive|get)\\b.{0,20}\\b(double|2x|x2|twice)\\b",
                "Promises to double your crypto or money. That is always a scam."));
        RULES.add(new Rule("guaranteed_profit", 45,
                "\\bguaranteed\\b.{0,20}\\b(profit|returns?|income|earnings?|payout)\\b|\\b\\d{1,4}\\s?%\\s?(daily|weekly|per day|a day|every day|monthly)\\b.{0,20}\\b(profit|return|roi|interest|income)?"
                        + "|\\b(risk[- ]free|no risk)\\b.{0,20}\\b(invest|investment|trading|profit)\\b",
                "Promises guaranteed or very high returns. Real investments never guarantee profit."));
        RULES.add(new Rule("giveaway", 35,
                "\\b(you|u)( have|'ve| ve)? (won|been selected|been chosen)\\b|\\bcongratulations?\\b.{0,60}\\b(winner|won|selected|prize|reward|gift)\\b"
                        + "|\\bclaim (your|the) (prize|reward|gift|bonus|airdrop|tokens?)\\b|\\b(free|giveaway)\\b.{0,20}\\b(iphone|usdt|btc|crypto|telegram premium|premium|nitro|robux|v-?bucks|gift card|airdrop|ton)\\b",
                "Says you won a prize or a free gift. Surprise prizes from strangers are a common trap."));
        RULES.add(new Rule("upfront_fee", 45,
                "\\b(pay|send|transfer|deposit)\\b.{0,30}\\b(small |a small |the )?(fee|deposit|tax|charge|commission|activation|unlock(ing)? fee|processing fee|withdrawal fee|customs)\\b"
                        + "|\\b(processing|activation|withdrawal|unlock|release|clearance) fee\\b",
                "Asks you to pay a fee first to receive money or a prize."));
        RULES.add(new Rule("urgency", 20,
                "\\b(urgent|urgently|immediately|right now|asap|within (24|48|12|1|2) ?(hours?|hrs?|minutes?|mins?)|last chance|only today|expires? (today|soon|in)|act now|limited (time|spots|slots|offer))\\b",
                "Pushes you to act fast so you don't stop to think."));
        RULES.add(new Rule("easy_money_job", 40,
                "\\b(earn|make|get)\\b.{0,15}(\\$|usd|rs\\.?|lkr|₹)?\\s?\\d[\\d,]*\\s?(\\$|usd|rs|lkr)?.{0,15}\\b(per|a|each|every)\\s(day|hour|task|week)\\b"
                        + "|\\b(work from home|part[- ]time job|simple tasks?|easy tasks?|like (videos|posts)|rate (hotels|products|apps))\\b.{0,40}\\b(earn|paid|salary|commission|income)\\b",
                "Offers easy money for simple tasks, a common recruitment scam."));
        RULES.add(new Rule("secrecy", 25,
                "\\b(don'?t|do not|never) (tell|share this with|inform) (anyone|anybody|your (family|parents|bank))\\b|\\bkeep (this|it) (secret|between us|confidential)\\b",
                "Asks you to keep it secret, which scammers do so nobody warns you."));
        RULES.add(new Rule("move_off_platform", 20,
                "\\b(message|text|contact|add) me on (whatsapp|signal|wechat)\\b|\\bcontinue (on|in) (whatsapp|another app)\\b",
                "Asks you to move to another app, often to avoid Telegram's scam reports."));
        RULES.add(new Rule("gift_cards", 40,
                "\\b(buy|send|purchase|get)\\b.{0,30}\\b(gift ?cards?|itunes cards?|google play cards?|steam cards?|amazon cards?|reload cards?)\\b",
                "Asks for gift cards as payment. No real company or official asks for that."));
        RULES.add(new Rule("remote_access", 50,
                "\\b(install|download|open)\\b.{0,30}\\b(anydesk|teamviewer|rustdesk|quick ?support|airdroid)\\b|\\bscreen ?shar(e|ing)\\b.{0,30}\\b(bank|account|app)\\b",
                "Asks you to install a remote control app. That lets them take over your phone."));
        RULES.add(new Rule("apk_install", 35,
                "\\b(install|download)\\b.{0,30}\\b(this |the |our )?(apk|app file|\\.apk)\\b",
                "Asks you to install an app file sent in chat, a common way to spread phone malware."));
    }

    /** What the check found in one message. */
    public static final class Report {
        public final int score;
        public final Verdict verdict;
        public final List<Finding> findings;

        Report(int score, Verdict verdict, List<Finding> findings) {
            this.score = score;
            this.verdict = verdict;
            this.findings = Collections.unmodifiableList(findings);
        }

        public boolean has(String code) {
            for (Finding f : findings) if (f.code.equals(code)) return true;
            return false;
        }
    }

    public static Report analyze(String text) {
        return analyze(text, false);
    }

    /**
     * @param text      the message text
     * @param hasLink   true when the message also carries a link or button, which makes most scam patterns stronger
     */
    public static Report analyze(String text, boolean hasLink) {
        List<Finding> findings = new ArrayList<>();
        if (text == null || text.trim().isEmpty()) {
            return new Report(0, Verdict.NO_RED_FLAGS, findings);
        }
        String normalized = normalize(text);
        int score = 0;
        for (Rule rule : RULES) {
            if (rule.pattern.matcher(normalized).find()) {
                findings.add(new Finding(rule.code, rule.weight, rule.message));
                score += rule.weight;
            }
        }
        // One pressure tactic alone is ordinary ("urgent meeting"). It only counts next to other signs.
        if (findings.size() == 1 && (findings.get(0).code.equals("urgency") || findings.get(0).code.equals("move_off_platform"))) {
            score = Math.min(score, 10);
        }
        if (hasLink && score >= 20) {
            findings.add(new Finding("with_link", 15, "It also asks you to open a link."));
            score += 15;
        }
        score = Math.min(100, score);
        return new Report(score, Verdict.fromScore(score, false), findings);
    }

    /** Undoes tricks that hide words from filters, such as "v.e.r.i.f.y" or "fr€e". */
    static String normalize(String text) {
        String s = text.toLowerCase(Locale.ROOT)
                .replace('€', 'e')
                .replace('​', ' ').replace('‌', ' ').replace('‍', ' ').replace('⁠', ' ');
        // Join single letters split by dots or spaces: "v.e.r.i.f.y" -> "verify"
        java.util.regex.Matcher m = Pattern.compile("\\b(?:[a-z][. ]){3,}[a-z]\\b").matcher(s);
        StringBuffer sb = new StringBuffer();
        while (m.find()) {
            m.appendReplacement(sb, m.group().replaceAll("[. ]", ""));
        }
        m.appendTail(sb);
        return sb.toString();
    }
}
