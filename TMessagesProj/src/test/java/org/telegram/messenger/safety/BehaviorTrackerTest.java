package org.telegram.messenger.safety;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.util.HashMap;
import java.util.Map;

public class BehaviorTrackerTest {

    private static final class MapStore implements BehaviorTracker.Store {
        final Map<String, String> map = new HashMap<>();

        public String get(String key) {
            return map.get(key);
        }

        public void put(String key, String value) {
            map.put(key, value);
        }

        public void remove(String key) {
            map.remove(key);
        }
    }

    private static BehaviorTracker.Event event(long chat, int id, int date) {
        BehaviorTracker.Event e = new BehaviorTracker.Event();
        e.senderId = 7;
        e.chatId = chat;
        e.messageId = id;
        e.date = date;
        return e;
    }

    @Test
    public void eachMessageCountsOnce() {
        BehaviorTracker t = new BehaviorTracker(new MapStore());
        BehaviorTracker.Event e = event(1, 10, 1000);
        e.links = 1;
        e.dangerousLinks = 1;
        assertTrue(t.record(e));
        assertFalse(t.record(e));
        assertEquals(1, t.get(7).dangerousLinks);
    }

    @Test
    public void survivesBeingSavedAndLoaded() {
        MapStore store = new MapStore();
        BehaviorTracker.Event e = event(5, 1, 2000);
        e.scamText = true;
        new BehaviorTracker(store).record(e);
        BehaviorTracker.Stats s = new BehaviorTracker(store).get(7);
        assertEquals(1, s.scamMessages);
        assertEquals(1, s.riskyChatCount());
        assertFalse(new BehaviorTracker(store).record(e));
    }

    @Test
    public void earliestPrivateMessageDecidesFirstMessage() {
        BehaviorTracker t = new BehaviorTracker(new MapStore());
        BehaviorTracker.Event later = event(9, 20, 5000);
        later.privateChat = true;
        t.record(later);
        assertFalse(t.get(7).firstPrivateMessageHadLink);
        BehaviorTracker.Event first = event(9, 2, 1000);
        first.privateChat = true;
        first.links = 1;
        t.record(first);
        assertTrue(t.get(7).firstPrivateMessageHadLink);
        assertEquals(1000, t.get(7).firstSeen);
    }

    @Test
    public void ownMessagesAreIgnored() {
        BehaviorTracker t = new BehaviorTracker(new MapStore());
        BehaviorTracker.Event e = event(1, 1, 1000);
        e.outgoing = true;
        e.dangerousLinks = 1;
        assertFalse(t.record(e));
        assertTrue(t.get(7).isEmpty());
    }

    @Test
    public void riskySenderInManyChatsRaisesTheTrustCardRisk() {
        BehaviorTracker t = new BehaviorTracker(new MapStore());
        for (int chat = 1; chat <= 3; chat++) {
            BehaviorTracker.Event e = event(chat, 1, 1000);
            e.links = 1;
            e.dangerousLinks = 1;
            t.record(e);
        }
        TrustAnalyzer.Input in = new TrustAnalyzer.Input();
        in.userId = 7_100_000_000L;
        in.hasPhoto = true;
        in.hasUsername = true;
        in.behavior = t.get(7);
        TrustAnalyzer.Card card = TrustAnalyzer.analyze(in);
        assertEquals(TrustAnalyzer.Level.CAUTION, card.level);
    }

    @Test
    public void agoReadsNaturally() {
        long now = 100L * 86400L * 1000L;
        assertEquals("3 days ago", BehaviorTracker.ago((int) (now / 1000L - 3 * 86400L), now));
        assertEquals("today", BehaviorTracker.ago((int) (now / 1000L - 60), now));
    }
}
