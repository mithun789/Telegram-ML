package org.telegram.messenger.safety;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.util.Collections;

import org.junit.Test;

public class LinkAnalyzerTest {

    private final LinkAnalyzer analyzer = new LinkAnalyzer();

    private LinkAnalyzer.Report check(String url) {
        return analyzer.analyze(url);
    }

    @Test
    public void realSitesAreTrusted() {
        assertEquals(Verdict.TRUSTED, check("https://telegram.org/faq").verdict);
        assertEquals(Verdict.TRUSTED, check("https://www.paypal.com/signin").verdict);
        assertEquals(Verdict.TRUSTED, check("https://github.com/mithun789").verdict);
        assertEquals(Verdict.TRUSTED, check("t.me/durov").verdict);
        assertEquals(Verdict.TRUSTED, check("https://www.combank.lk").verdict);
        assertEquals(Verdict.TRUSTED, check("https://www.amazon.co.uk/dp/123").verdict);
    }

    @Test
    public void ordinarySitesHaveNoRedFlags() {
        String[] ok = {
                "https://mithunkumar.netlify.app",
                "https://en.wikipedia.org/wiki/Phishing",
                "https://docs.unity3d.com/Manual/index.html",
                "https://www.sliit.lk",
                "https://yahoo.finance.com",
                "https://community.example.org/forum",
                "https://store.steampowered.com/app/123",
        };
        for (String url : ok) {
            assertFalse(url + " " + check(url).findings, check(url).verdict.isRisky());
        }
    }

    @Test
    public void digitAndLetterLookalikesAreDangerous() {
        LinkAnalyzer.Report r = check("https://paypa1.com/login");
        assertEquals(Verdict.DANGEROUS, r.verdict);
        assertEquals("paypal", r.imitates);
        assertEquals(Verdict.DANGEROUS, check("https://telegrarn.org").verdict);
        assertEquals(Verdict.DANGEROUS, check("http://g00gle.com").verdict);
        assertEquals(Verdict.DANGEROUS, check("https://pay-pal.com/verify").verdict);
    }

    @Test
    public void otherAlphabetLookalikesAreDangerous() {
        // "pаypal" with a Cyrillic а
        LinkAnalyzer.Report r = check("https://pаypal.com/");
        assertEquals(Verdict.DANGEROUS, r.verdict);
        assertTrue(r.has("mixed_scripts") || r.has("lookalike"));
        // Same thing written as punycode
        LinkAnalyzer.Report p = check("https://xn--pypal-4ve.com/");
        assertEquals(Verdict.DANGEROUS, p.verdict);
        assertTrue(p.host.contains("а"));
    }

    @Test
    public void brandOnSomeoneElsesSite() {
        LinkAnalyzer.Report r = check("https://paypal.com.secure-login.net/account");
        assertEquals(Verdict.DANGEROUS, r.verdict);
        assertTrue(r.has("brand_in_subdomain"));
        assertEquals("secure-login.net", r.site);

        assertTrue(check("https://telegram-premium.xyz/gift").verdict.isRisky());
        assertTrue(check("https://telegram.xyz").verdict.isRisky());
        assertTrue(check("https://binance-airdrop.top/claim").verdict == Verdict.DANGEROUS);
    }

    @Test
    public void wordsNearBrandsAreNotLookalikes() {
        assertFalse(check("https://finance.com").has("near_lookalike"));
    }

    @Test
    public void atSignTrick() {
        LinkAnalyzer.Report r = check("https://www.paypal.com@evil.example/login");
        assertEquals(Verdict.DANGEROUS, r.verdict);
        assertTrue(r.has("userinfo"));
        assertEquals("evil.example", r.host);
    }

    @Test
    public void shortLinksAndIpAddresses() {
        LinkAnalyzer.Report s = check("https://bit.ly/3abcXYZ");
        assertTrue(s.shortLink);
        assertEquals(Verdict.SUSPICIOUS, s.verdict);
        assertTrue(check("http://185.23.11.9/login.php").verdict.isRisky());
    }

    @Test
    public void scriptLinksAreDangerous() {
        assertEquals(Verdict.DANGEROUS, check("javascript:alert(1)").verdict);
        assertEquals(Verdict.DANGEROUS, check("data:text/html;base64,PHNjcmlwdD4=").verdict);
    }

    @Test
    public void downloads() {
        LinkAnalyzer.Report apk = check("https://files.example.com/WhatsApp_Gold.apk");
        assertEquals(Verdict.SUSPICIOUS, apk.verdict);
        assertEquals("WhatsApp_Gold.apk", apk.fileName);
        assertEquals(Verdict.DANGEROUS, check("https://cdn.example.com/invoice.pdf.apk").verdict);
        assertEquals(Verdict.DANGEROUS, LinkAnalyzer.fileVerdict("Photo_2024.jpg.exe"));
        assertEquals(Verdict.NO_RED_FLAGS, LinkAnalyzer.fileVerdict("level_design.unitypackage"));
        assertEquals(Verdict.NO_RED_FLAGS, LinkAnalyzer.fileVerdict("report.pdf"));
    }

    @Test
    public void linkTextThatShowsAnotherSite() {
        LinkAnalyzer.Report r = analyzer.analyze("https://bad-site.example/x", "https://www.combank.lk/login");
        assertTrue(r.has("text_mismatch"));
        assertEquals(Verdict.DANGEROUS, r.verdict);
        // Normal words as link text are fine.
        assertFalse(analyzer.analyze("https://example.com/a", "click here").has("text_mismatch"));
        assertFalse(analyzer.analyze("https://www.example.com/a", "example.com").has("text_mismatch"));
    }

    @Test
    public void officialSoundingTelegramUsernames() {
        assertTrue(check("https://t.me/TelegramSupportTeam").has("fake_official_username"));
        assertTrue(check("https://t.me/premium_official_gift").verdict.isRisky());
        assertFalse(check("https://t.me/telegram").has("fake_official_username"));
        assertFalse(check("https://t.me/unity3d_devs").has("fake_official_username"));
    }

    @Test
    public void userBlockedSites() {
        LinkAnalyzer mine = new LinkAnalyzer(Collections.singleton("shady.example"));
        assertEquals(Verdict.DANGEROUS, mine.analyze("https://www.shady.example/promo").verdict);
    }

    @Test
    public void registrableDomain() {
        assertEquals("evil.net", LinkAnalyzer.registrableDomain("a.b.evil.net"));
        assertEquals("combank.lk", LinkAnalyzer.registrableDomain("www.combank.lk"));
        assertEquals("bank.com.lk", LinkAnalyzer.registrableDomain("online.bank.com.lk"));
        assertEquals("someone.github.io", LinkAnalyzer.registrableDomain("someone.github.io"));
    }
}
