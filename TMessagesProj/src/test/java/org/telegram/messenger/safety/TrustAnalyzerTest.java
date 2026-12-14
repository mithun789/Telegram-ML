package org.telegram.messenger.safety;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class TrustAnalyzerTest {

    private static TrustAnalyzer.Input stranger() {
        TrustAnalyzer.Input in = new TrustAnalyzer.Input();
        in.userId = 8_400_000_000L;
        in.commonChats = 0;
        return in;
    }

    @Test
    public void telegramScamLabelIsHighRisk() {
        TrustAnalyzer.Input in = stranger();
        in.scam = true;
        TrustAnalyzer.Card c = TrustAnalyzer.analyze(in);
        assertEquals(TrustAnalyzer.Level.HIGH_RISK, c.level);
        assertTrue(c.facts.toString().contains("SCAM"));
    }

    @Test
    public void fakeLabelAndCasBanAreHighRisk() {
        TrustAnalyzer.Input fake = stranger();
        fake.fake = true;
        assertEquals(TrustAnalyzer.Level.HIGH_RISK, TrustAnalyzer.analyze(fake).level);

        TrustAnalyzer.Input cas = new TrustAnalyzer.Input();
        cas.userId = 1_200_000_000L;
        cas.casBanned = true;
        assertEquals(TrustAnalyzer.Level.HIGH_RISK, TrustAnalyzer.analyze(cas).level);
    }

    @Test
    public void bareNewStrangerNeedsCaution() {
        TrustAnalyzer.Input in = stranger();
        TrustAnalyzer.Card c = TrustAnalyzer.analyze(in);
        assertEquals(TrustAnalyzer.Level.CAUTION, c.level);
        assertEquals("recently (2025 or later)", c.accountAge);
    }

    @Test
    public void scamMessagesRaiseTheRisk() {
        TrustAnalyzer.Input in = new TrustAnalyzer.Input();
        in.userId = 500_000_000L;
        in.hasPhoto = true;
        in.hasUsername = true;
        in.commonChats = 2;
        assertEquals(TrustAnalyzer.Level.LOOKS_OK, TrustAnalyzer.analyze(in).level);
        in.scamMessagesSeen = 2;
        assertEquals(TrustAnalyzer.Level.CAUTION, TrustAnalyzer.analyze(in).level);
    }

    @Test
    public void contactsAndYourOwnMarks() {
        TrustAnalyzer.Input friend = new TrustAnalyzer.Input();
        friend.userId = 900_000_000L;
        friend.mutualContact = true;
        friend.contact = true;
        friend.hasPhoto = true;
        assertEquals(TrustAnalyzer.Level.TRUSTED, TrustAnalyzer.analyze(friend).level);

        TrustAnalyzer.Input blocked = new TrustAnalyzer.Input();
        blocked.userId = 900_000_000L;
        blocked.mutualContact = true;
        blocked.myMark = TrustAnalyzer.MyMark.BLOCKED;
        blocked.myNote = "Tried to sell me fake Unity assets";
        TrustAnalyzer.Card c = TrustAnalyzer.analyze(blocked);
        assertEquals(TrustAnalyzer.Level.HIGH_RISK, c.level);
        assertTrue(c.facts.toString().contains("fake Unity assets"));

        TrustAnalyzer.Input mine = stranger();
        mine.myMark = TrustAnalyzer.MyMark.TRUSTED;
        assertEquals(TrustAnalyzer.Level.TRUSTED, TrustAnalyzer.analyze(mine).level);
    }

    @Test
    public void verifiedButScamIsStillHighRisk() {
        TrustAnalyzer.Input in = stranger();
        in.verified = true;
        in.scam = true;
        assertEquals(TrustAnalyzer.Level.HIGH_RISK, TrustAnalyzer.analyze(in).level);
    }
}
