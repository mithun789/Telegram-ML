package org.telegram.messenger.safety;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import com.sun.net.httpserver.HttpServer;

import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

public class LinkInspectorTest {

    private HttpServer server;
    private String base;

    @Before
    public void start() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/short", ex -> {
            ex.getResponseHeaders().add("Location", "/hop2");
            ex.sendResponseHeaders(302, -1);
            ex.close();
        });
        server.createContext("/hop2", ex -> {
            ex.getResponseHeaders().add("Location", "/page");
            ex.sendResponseHeaders(301, -1);
            ex.close();
        });
        server.createContext("/page", ex -> {
            if (ex.getRequestHeaders().containsKey("Cookie")) throw new IllegalStateException("cookie sent");
            byte[] body = "<html><head><title>Verify &amp; Login</title></head><body><input type='password'></body></html>"
                    .getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "text/html; charset=utf-8");
            ex.sendResponseHeaders(200, body.length);
            try (OutputStream os = ex.getResponseBody()) {
                os.write(body);
            }
        });
        server.createContext("/file", ex -> {
            byte[] body = new byte[10];
            ex.getResponseHeaders().add("Content-Type", "application/vnd.android.package-archive");
            ex.getResponseHeaders().add("Content-Disposition", "attachment; filename=\"invoice.pdf.apk\"");
            ex.sendResponseHeaders(200, body.length);
            try (OutputStream os = ex.getResponseBody()) {
                os.write(body);
            }
        });
        server.createContext("/loop", ex -> {
            ex.getResponseHeaders().add("Location", "/loop");
            ex.sendResponseHeaders(302, -1);
            ex.close();
        });
        server.start();
        base = "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @After
    public void stop() {
        server.stop(0);
    }

    @Test
    public void followsRedirectsAndReadsTitle() {
        LinkInspector.Result r = new LinkInspector(new LinkAnalyzer()).inspect(base + "/short");
        assertEquals(3, r.hops.size());
        assertTrue(r.finalUrl.endsWith("/page"));
        assertEquals("Verify & Login", r.title);
        assertTrue(r.asksForPassword);
        assertTrue(r.verdict.isRisky());
    }

    @Test
    public void spotsDisguisedAppDownloads() {
        LinkInspector.Result r = new LinkInspector(new LinkAnalyzer()).inspect(base + "/file");
        assertEquals("invoice.pdf.apk", r.fileName);
        assertEquals(Verdict.DANGEROUS, r.verdict);
    }

    @Test
    public void stopsRedirectLoops() {
        LinkInspector.Result r = new LinkInspector(new LinkAnalyzer()).inspect(base + "/loop");
        assertEquals(LinkInspector.MAX_REDIRECTS + 1, r.hops.size());
        assertTrue(r.error.contains("Too many redirects"));
    }

    @Test
    public void neverContactsDangerousSites() {
        LinkInspector.Result r = new LinkInspector(new LinkAnalyzer()).inspect("https://paypa1.com/login");
        assertEquals(1, r.hops.size());
        assertEquals(0, r.hops.get(0).status);
        assertTrue(r.error.contains("Stopped before contacting"));
    }
}
