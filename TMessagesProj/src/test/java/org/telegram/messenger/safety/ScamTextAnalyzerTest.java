package org.telegram.messenger.safety;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class ScamTextAnalyzerTest {

    private static Verdict v(String text) {
        return ScamTextAnalyzer.analyze(text).verdict;
    }

    @Test
    public void askingForTheLoginCodeIsDangerous() {
        assertEquals(Verdict.DANGEROUS, v("Hi, I sent you a code by mistake, please send me the code you just received"));
        assertEquals(Verdict.DANGEROUS, v("To keep your account, share your 5-digit login code with us"));
        assertTrue(ScamTextAnalyzer.analyze("Please give me your seed phrase to sync the wallet").has("asks_for_code"));
    }

    @Test
    public void fakeSupportThreat() {
        ScamTextAnalyzer.Report r = ScamTextAnalyzer.analyze(
                "Telegram Support: your account will be permanently blocked within 24 hours. Verify your account here", true);
        assertEquals(Verdict.DANGEROUS, r.verdict);
        assertTrue(r.has("fake_support"));
        assertTrue(r.has("account_threat"));
    }

    @Test
    public void cryptoDoublingAndInvestment() {
        assertEquals(Verdict.DANGEROUS, v("Send 0.1 BTC to this wallet and receive back double instantly!"));
        assertEquals(Verdict.DANGEROUS, v("Double your USDT in 2 hours, guaranteed profit, risk-free investment"));
        assertTrue(v("Earn 20% daily profit with our trading bot").isRisky());
    }

    @Test
    public void giveawaysAndFees() {
        assertTrue(v("Congratulations! You have been selected as the winner of a free iPhone. Claim your prize now").isRisky());
        assertEquals(Verdict.DANGEROUS, v("You won $5000! Just pay a small processing fee to release it, urgent"));
    }

    @Test
    public void taskJobs() {
        assertTrue(v("Part-time job: like videos on YouTube and earn Rs 5000 per day, simple tasks, paid daily").isRisky());
    }

    @Test
    public void splitLettersAreJoined() {
        assertTrue(ScamTextAnalyzer.analyze("please v.e.r.i.f.y your account").has("verify_account"));
    }

    @Test
    public void normalMessagesAreFine() {
        String[] ok = {
                "Hey, are we still meeting at 4 for the Unity project?",
                "Urgent: the lecture moved to room 402",
                "Can you send me the Blender file when you're done?",
                "I paid the electricity bill, the receipt is in the group",
                "Check the code I pushed to GitHub, the build is failing",
                "Telegram is down for me, is it working for you?",
                "Congratulations on your exam results!",
                "",
        };
        for (String text : ok) {
            assertFalse(text + " -> " + ScamTextAnalyzer.analyze(text).findings, v(text).isRisky());
        }
    }
}
