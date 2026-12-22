package org.telegram.messenger.safety;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.util.Arrays;
import java.util.List;

public class LinkFinderTest {

    @Test
    public void findsBareScamDomains() {
        List<String> links = LinkFinder.find("Claim now at paypal-verify.top/login, before midnight!");
        assertEquals(Arrays.asList("paypal-verify.top/login"), links);
    }

    @Test
    public void findsFullAddressesAndDropsTrailingPunctuation() {
        assertEquals(Arrays.asList("https://example.com/a?b=1"), LinkFinder.find("see (https://example.com/a?b=1)."));
        assertEquals(Arrays.asList("www.daraz.lk"), LinkFinder.find("order on www.daraz.lk."));
    }

    @Test
    public void keepsBracketsThatBelongToTheAddress() {
        assertEquals(Arrays.asList("https://en.wikipedia.org/wiki/Unity_(game_engine)"),
                LinkFinder.find("read https://en.wikipedia.org/wiki/Unity_(game_engine)"));
    }

    @Test
    public void ignoresCodeFilesEmailsAndVersions() {
        assertTrue(LinkFinder.find("check PlayerController.cs and README.md, v1.2.3, e.g. this").isEmpty());
        assertTrue(LinkFinder.find("mail me at someone@gmail.com").isEmpty());
        assertTrue(LinkFinder.find("version 13.4.6 is out").isEmpty());
    }

    @Test
    public void listsEachLinkOnceAndStopsAtTheLimit() {
        StringBuilder sb = new StringBuilder("a.com a.com ");
        for (int i = 0; i < 20; i++) sb.append("site").append(i).append(".xyz ");
        List<String> links = LinkFinder.find(sb.toString());
        assertEquals(LinkFinder.MAX_LINKS, links.size());
        assertEquals("a.com", links.get(0));
        assertEquals("site0.xyz", links.get(1));
    }
}
