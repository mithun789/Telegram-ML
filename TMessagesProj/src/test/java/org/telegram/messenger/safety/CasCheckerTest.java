package org.telegram.messenger.safety;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

import org.junit.Test;

public class CasCheckerTest {

    @Test
    public void bannedAnswerIsRead() {
        CasChecker.Result r = CasChecker.parse("{\"ok\":true,\"result\":{\"offenses\":3,\"messages\":[]}}");
        assertEquals(Boolean.TRUE, r.banned);
        assertEquals(3, r.offenses);
    }

    @Test
    public void notBannedAnswerIsRead() {
        CasChecker.Result r = CasChecker.parse("{\"ok\":false,\"description\":\"Record not found.\"}");
        assertEquals(Boolean.FALSE, r.banned);
    }

    @Test
    public void garbageGivesNoAnswer() {
        assertNull(CasChecker.parse("<html>").banned);
        assertNull(new CasChecker("http://127.0.0.1:1/check").check(42, null).banned);
    }
}
