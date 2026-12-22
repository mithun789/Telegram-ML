package org.telegram.messenger.safety;

/**
 * How risky something looks after the on-device checks. Ordered from least to most risky,
 * so {@link #max(Verdict, Verdict)} picks the worse one.
 */
public enum Verdict {
    /** A well-known site or a trusted person. */
    TRUSTED,
    /** Nothing suspicious was found, but the site or person is not known. */
    NO_RED_FLAGS,
    /** At least one warning sign. Worth a second look. */
    SUSPICIOUS,
    /** Strong signs of a scam or a fake site. */
    DANGEROUS;

    public static Verdict max(Verdict a, Verdict b) {
        if (a == null) return b;
        if (b == null) return a;
        return a.ordinal() >= b.ordinal() ? a : b;
    }

    public boolean isRisky() {
        return this == SUSPICIOUS || this == DANGEROUS;
    }

    /** Turns a 0..100 risk score into a verdict. */
    public static Verdict fromScore(int score, boolean trusted) {
        if (score >= 60) return DANGEROUS;
        if (score >= 25) return SUSPICIOUS;
        return trusted ? TRUSTED : NO_RED_FLAGS;
    }
}
