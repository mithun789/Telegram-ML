package org.telegram.messenger.safety;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/** Sinhala, Singlish and Sri Lankan scams, and ordinary chats that must stay quiet. */
public class SriLankaScamTextTest {

    private static ScamTextAnalyzer.Report check(String text) {
        return ScamTextAnalyzer.analyze(text, false);
    }

    @Test
    public void sinhalaOtpRequestIsDangerous() {
        ScamTextAnalyzer.Report r = check("ඔබගේ දුරකථනයට ආපු OTP අංකය අපට එවන්න");
        assertTrue(r.has("asks_for_code_si"));
        assertEquals(Verdict.DANGEROUS, r.verdict);
    }

    @Test
    public void singlishOtpRequestIsDangerous() {
        ScamTextAnalyzer.Report r = check("machan oyage phone ekata awa otp eka ewanna ikmanata");
        assertTrue(r.has("asks_for_code_si"));
        assertEquals(Verdict.DANGEROUS, r.verdict);
    }

    @Test
    public void sinhalaWithZeroWidthJoinerStillMatches() {
        // "ත්‍යාග" (prize) is normally typed with a zero-width joiner inside it.
        ScamTextAnalyzer.Report r = check("සුබ පැතුම්! ඔබට ත්\u200Dයාගයක් ලැබී ඇත. ගාස්තුව ගෙවන්න");
        assertTrue(r.has("giveaway_si"));
        assertTrue(r.has("upfront_fee_si"));
        assertTrue(r.verdict.isRisky());
    }

    @Test
    public void singlishPrizeWithFeeIsRisky() {
        ScamTextAnalyzer.Report r = check("oyata lottery eka dinuma! prize eka ganna fee eka gewanna ez cash walin");
        assertTrue(r.has("giveaway_si"));
        assertTrue(r.has("upfront_fee_si"));
        assertTrue(r.has("mobile_money"));
        assertEquals(Verdict.DANGEROUS, r.verdict);
    }

    @Test
    public void fakeBankAndParcelMessagesAreFlagged() {
        assertTrue(check("BOC Alert: your account is blocked. Update your KYC now").has("fake_bank_lk"));
        assertTrue(check("SL Post: your parcel is on hold due to unpaid customs. Pay at slpost-lk.top").has("fake_parcel_lk"));
    }

    @Test
    public void homeJobOfferIsFlagged() {
        ScamTextAnalyzer.Report r = check("gedara idan salli hamba karanna puluwan, dawasata rs 15,000");
        assertTrue(r.has("easy_money_job_si"));
        assertTrue(r.verdict.isRisky());
    }

    @Test
    public void ordinaryChatsStayQuiet() {
        assertFalse(check("machan send me the code for the unity project").verdict.isRisky());
        assertFalse(check("can you share the source code on github").verdict.isRisky());
        assertFalse(check("machan mata reload ekak danna puluwanda? heta gewannam").verdict.isRisky());
        assertFalse(check("Daraz parcel eka heta delivery wenawa, cash on delivery").verdict.isRisky());
        assertFalse(check("dawasata 3 parak beheth bonna").verdict.isRisky());
        assertFalse(check("ගෙදර ගිහින් කතා කරමු").verdict.isRisky());
    }

    @Test
    public void englishCodeRequestStillCaught() {
        assertTrue(check("Telegram support: send me the login code you just received").verdict.isRisky());
        assertTrue(check("please share your verification code with me").has("asks_for_code"));
    }
}
