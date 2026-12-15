package org.telegram.messenger.safety;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Builds a "trust card" for a person from what the app can legitimately see.
 * <p>
 * Telegram does not tell apps how many times someone was reported. Instead this uses Telegram's own
 * SCAM and FAKE labels, the verified badge, whether they are your contact, groups you share,
 * whether they have a photo and username, a rough account age from their user ID, an optional
 * public anti-spam ban list (CAS), and your own private notes on this phone.
 * <p>
 * Pure Java, so it can be unit tested.
 */
public final class TrustAnalyzer {

    /** Your own private mark for a person, kept only on this phone. */
    public enum MyMark { NONE, TRUSTED, BLOCKED }

    /** Everything known about the person. Fields left at their defaults mean "unknown". */
    public static final class Input {
        public long userId;
        public boolean self;
        public boolean bot;
        public boolean deleted;
        public boolean contact;
        public boolean mutualContact;
        public boolean verified;
        /** Telegram's own SCAM label. */
        public boolean scam;
        /** Telegram's own FAKE label (impersonating someone). */
        public boolean fake;
        public boolean support;
        public boolean premium;
        public boolean hasPhoto;
        public boolean hasUsername;
        public boolean hasPhoneVisible;
        /** Groups you share with them, or -1 when not loaded yet. */
        public int commonChats = -1;
        /** True if a public ban list (CAS) lists them, null when not checked. */
        public Boolean casBanned;
        public MyMark myMark = MyMark.NONE;
        public String myNote;
        /** Messages they've sent you that looked like scams, counted on this phone. */
        public int scamMessagesSeen;
        /** How they've behaved in messages this phone has seen. Null when nothing was recorded. */
        public BehaviorTracker.Stats behavior;
        /** The current time, so "first seen" can say how long ago. */
        public long nowMillis = System.currentTimeMillis();
    }

    public enum Level {
        /** You marked them as trusted, or they're verified or a mutual contact. */
        TRUSTED,
        /** Looks normal. */
        LOOKS_OK,
        /** A stranger with little to go on. */
        UNKNOWN,
        /** Several warning signs. */
        CAUTION,
        /** Telegram flagged them, a ban list lists them, or you blocked them. */
        HIGH_RISK
    }

    public static final class Fact {
        public final boolean good;
        public final String text;

        Fact(boolean good, String text) {
            this.good = good;
            this.text = text;
        }

        @Override
        public String toString() {
            return (good ? "+ " : "- ") + text;
        }
    }

    public static final class Card {
        public final Level level;
        public final int risk;
        public final List<Fact> facts;
        public final String accountAge;

        Card(Level level, int risk, List<Fact> facts, String accountAge) {
            this.level = level;
            this.risk = risk;
            this.facts = Collections.unmodifiableList(facts);
            this.accountAge = accountAge;
        }

        public boolean isStranger() {
            return level == Level.UNKNOWN || level == Level.CAUTION || level == Level.HIGH_RISK;
        }
    }

    public static Card analyze(Input in) {
        List<Fact> facts = new ArrayList<>();
        int risk = 0;
        boolean forceHigh = false;
        boolean forceTrusted = false;

        if (in.self) {
            facts.add(new Fact(true, "This is you."));
            return new Card(Level.TRUSTED, 0, facts, null);
        }
        if (in.myMark == MyMark.BLOCKED) {
            facts.add(new Fact(false, "You put them on your blocklist."));
            forceHigh = true;
        } else if (in.myMark == MyMark.TRUSTED) {
            facts.add(new Fact(true, "You marked them as someone you trust."));
            forceTrusted = true;
        }
        if (in.myNote != null && !in.myNote.trim().isEmpty()) {
            facts.add(new Fact(in.myMark != MyMark.BLOCKED, "Your note: " + in.myNote.trim()));
        }
        if (in.scam) {
            facts.add(new Fact(false, "Telegram labelled this account SCAM after many user reports."));
            forceHigh = true;
        }
        if (in.fake) {
            facts.add(new Fact(false, "Telegram labelled this account FAKE: it pretends to be someone else."));
            forceHigh = true;
        }
        if (Boolean.TRUE.equals(in.casBanned)) {
            facts.add(new Fact(false, "Listed on the CAS anti-spam ban list for spamming groups."));
            forceHigh = true;
        } else if (Boolean.FALSE.equals(in.casBanned)) {
            facts.add(new Fact(true, "Not on the CAS anti-spam ban list."));
        }
        if (in.deleted) {
            facts.add(new Fact(false, "This account was deleted."));
            risk += 20;
        }
        if (in.verified) {
            facts.add(new Fact(true, "Verified by Telegram."));
            forceTrusted = forceTrusted || !forceHigh;
        }
        if (in.support) {
            facts.add(new Fact(true, "Official Telegram support account."));
            forceTrusted = forceTrusted || !forceHigh;
        }
        if (in.mutualContact) {
            facts.add(new Fact(true, "You both have each other in contacts."));
            forceTrusted = forceTrusted || !forceHigh;
        } else if (in.contact) {
            facts.add(new Fact(true, "In your contacts."));
            risk -= 20;
        } else {
            facts.add(new Fact(false, "Not in your contacts."));
            risk += 15;
        }
        if (in.commonChats > 0) {
            facts.add(new Fact(true, "You share " + in.commonChats + (in.commonChats == 1 ? " group." : " groups.")));
            risk -= Math.min(20, in.commonChats * 5);
        } else if (in.commonChats == 0) {
            facts.add(new Fact(false, "You share no groups."));
            risk += 10;
        }
        if (!in.hasPhoto) {
            facts.add(new Fact(false, "No profile photo."));
            risk += 10;
        }
        if (!in.hasUsername && !in.bot) {
            facts.add(new Fact(false, "No username."));
            risk += 5;
        }
        if (in.premium) {
            facts.add(new Fact(true, "Has Telegram Premium (a paid account)."));
            risk -= 5;
        }
        if (in.bot) {
            facts.add(new Fact(false, "This is a bot, not a person."));
            risk += 5;
        }
        BehaviorTracker.Stats b = in.behavior;
        int scams = Math.max(in.scamMessagesSeen, b == null ? 0 : b.scamMessages);
        if (scams > 0) {
            facts.add(new Fact(false, "Sent " + scams + (scams == 1 ? " message" : " messages") + " that looked like a scam."));
            risk += Math.min(50, 25 * scams);
        }
        if (b != null) {
            risk += behaviorRisk(b, in, facts);
        }

        String age = accountAge(in.userId);
        if (age != null) {
            boolean isNew = in.userId >= NEW_ACCOUNT_ID;
            facts.add(new Fact(!isNew, "Account made " + age + " (rough guess from the user ID)."));
            if (isNew) risk += 15;
        }

        risk = Math.max(0, Math.min(100, risk));
        Level level;
        if (forceHigh) {
            level = Level.HIGH_RISK;
            risk = 100;
        } else if (forceTrusted) {
            level = Level.TRUSTED;
            risk = Math.min(risk, 10);
        } else if (risk >= 50) {
            level = Level.CAUTION;
        } else if (risk >= 25) {
            level = Level.UNKNOWN;
        } else {
            level = Level.LOOKS_OK;
        }
        return new Card(level, risk, facts, age);
    }

    /** Adds what their messages showed, and returns how much it adds to the risk. */
    static int behaviorRisk(BehaviorTracker.Stats b, Input in, List<Fact> facts) {
        int risk = 0;
        if (b.dangerousLinks > 0) {
            facts.add(new Fact(false, "Sent " + b.dangerousLinks + (b.dangerousLinks == 1 ? " dangerous link." : " dangerous links.")));
            risk += Math.min(60, 30 * b.dangerousLinks);
        }
        if (b.suspiciousLinks > 0) {
            facts.add(new Fact(false, "Sent " + b.suspiciousLinks + (b.suspiciousLinks == 1 ? " suspicious link." : " suspicious links.")));
            risk += Math.min(30, 10 * b.suspiciousLinks);
        }
        if (b.appFiles > 0) {
            facts.add(new Fact(false, "Sent " + (b.appFiles == 1 ? "an app or program file." : b.appFiles + " app or program files.")));
            risk += 20;
        }
        if (b.riskyChatCount() >= 2) {
            facts.add(new Fact(false, "Posted risky things in " + b.riskyChatCount() + " different chats you're in."));
            risk += 20;
        }
        if (b.firstPrivateMessageHadLink && !in.contact && !in.mutualContact) {
            facts.add(new Fact(false, "Their first message to you already had a link or a file."));
            risk += 15;
        }
        if (b.linkMessages > 0 && b.dangerousLinks == 0 && b.suspiciousLinks == 0) {
            facts.add(new Fact(true, "Links they sent had no red flags."));
        }
        String seen = BehaviorTracker.ago(b.firstSeen, in.nowMillis);
        if (seen != null) {
            facts.add(new Fact(true, "First message you've seen from them: " + seen + "."));
        }
        return risk;
    }

    /**
     * User IDs only grow, so a high ID means a newer account. These ranges are approximate and only
     * meant as a hint. Update NEW_ACCOUNT_ID over time.
     */
    static final long NEW_ACCOUNT_ID = 8_000_000_000L;

    static String accountAge(long userId) {
        if (userId <= 0) return null;
        if (userId < 1_000_000_000L) return "before 2020";
        if (userId < 2_200_000_000L) return "around 2020 to 2021";
        if (userId < 5_500_000_000L) return "around 2021 to 2022";
        if (userId < 6_500_000_000L) return "around 2023";
        if (userId < 7_500_000_000L) return "around 2024";
        if (userId < NEW_ACCOUNT_ID) return "around 2025";
        return "recently (2025 or later)";
    }
}
