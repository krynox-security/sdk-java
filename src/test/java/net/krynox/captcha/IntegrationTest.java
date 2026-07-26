package net.krynox.captcha;

import static org.junit.jupiter.api.Assertions.*;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;

/**
 * Integration tests — the real SDK over real HTTP against a local mock data plane
 * (com.sun.net.httpserver.HttpServer). Covers: happy-path golden-fixture parsing +
 * exact body shape (remoteip omitted when absent), 500→200 and 429→200 retries with
 * a stable idempotency key, exhausted retries, timeout, API failure parsing,
 * classify()/classifyFields()/feedback(), the User-Agent header, both derived-URL
 * shapes, and that "honeypot"/"sitekey" are never sent.
 */
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
final class IntegrationTest {

  record Recorded(String path, JsonObject body, String raw, String userAgent) {}

  private static final String SECRET = "kcps_test_secret";
  private static final List<Recorded> recorded = Collections.synchronizedList(new ArrayList<>());
  private static final Map<String, AtomicInteger> hits = new ConcurrentHashMap<>();

  private static HttpServer server;
  private static ExecutorService executor;
  private static String base;
  private static JsonObject golden;

  @BeforeAll
  static void start() throws Exception {
    try (var stream = IntegrationTest.class.getResourceAsStream("/golden-v1.json")) {
      assertNotNull(stream);
      golden =
          JsonParser.parseReader(new InputStreamReader(stream, StandardCharsets.UTF_8))
              .getAsJsonObject();
    }
    server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    executor = Executors.newCachedThreadPool();
    server.setExecutor(executor);
    server.createContext("/", IntegrationTest::handle);
    server.start();
    base = "http://127.0.0.1:" + server.getAddress().getPort();
  }

  @AfterAll
  static void stop() {
    server.stop(0);
    executor.shutdownNow();
  }

  private static void handle(HttpExchange ex) throws IOException {
    String path = ex.getRequestURI().getPath();
    String raw = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
    JsonObject body =
        raw.isEmpty() ? new JsonObject() : JsonParser.parseString(raw).getAsJsonObject();
    recorded.add(new Recorded(path, body, raw, ex.getRequestHeaders().getFirst("User-Agent")));
    int n = hits.computeIfAbsent(path, k -> new AtomicInteger()).incrementAndGet();
    switch (path) {
      case "/siteverify", "/sv-remoteip" -> send(ex, 200, golden.get("verify").toString());
      case "/fail" -> send(ex, 200, golden.get("error").toString());
      case "/retry500" -> {
        if (n == 1) send(ex, 500, "{\"error\":\"boom\"}");
        else send(ex, 200, golden.get("verify").toString());
      }
      case "/retry429" -> {
        if (n == 1) send(ex, 429, "{\"error\":\"rate-limited\"}");
        else send(ex, 200, golden.get("verify").toString());
      }
      case "/exhaust" -> send(ex, 500, "boom"); // non-JSON body → SDK yields request-failed
      case "/slow" -> {
        try {
          Thread.sleep(1500);
        } catch (InterruptedException e) {
          Thread.currentThread().interrupt();
        }
        try {
          send(ex, 200, golden.get("verify").toString());
        } catch (IOException ignored) {
          // client timed out and went away — expected in the timeout scenario
        }
      }
        // Both derived-URL shapes: `<base>/siteverify` collapses to `<base>/classify`, while a
        // plain base endpoint (`/base`, with or without a trailing slash) appends to give
        // `/base/classify`.
      case "/classify", "/base/classify" -> send(ex, 200, golden.get("classify").toString());
      case "/feedback", "/base/feedback" -> send(ex, 200, "{\"ok\":true,\"corrected\":true}");
      default -> send(ex, 404, "{\"error\":\"not-found\"}");
    }
  }

  private static void send(HttpExchange ex, int status, String body) throws IOException {
    byte[] b = body.getBytes(StandardCharsets.UTF_8);
    ex.getResponseHeaders().set("Content-Type", "application/json");
    ex.sendResponseHeaders(status, b.length);
    try (OutputStream os = ex.getResponseBody()) {
      os.write(b);
    }
  }

  private static List<Recorded> at(String path) {
    synchronized (recorded) {
      return recorded.stream().filter(r -> r.path().equals(path)).collect(Collectors.toList());
    }
  }

  @Test
  @Order(1)
  void happyPathParsesGoldenFixtureAndSendsExactBody() {
    KrynoxCaptcha k = new KrynoxCaptcha(SECRET, base + "/siteverify", Duration.ofSeconds(2));
    KrynoxCaptcha.Result r = k.verify("test-token");

    assertTrue(r.success());
    assertEquals(0.91, r.score().doubleValue(), 1e-9);
    assertEquals("low", r.risk());
    assertEquals("app.example.com", r.hostname());
    assertEquals("2026-07-19T00:00:00.000Z", r.challengeTs());
    assertEquals(List.of("verified-agent"), r.reasons());
    assertEquals(List.of(), r.errorCodes());
    assertEquals("signup", r.action());
    assertEquals("order-42", r.cdata());
    assertNotNull(r.agent());
    assertTrue(r.agent().verified());
    assertEquals("ExampleBot", r.agent().name());
    assertTrue(r.agent().allowlisted());
    assertNotNull(r.human());
    assertTrue(r.human().attested());
    assertEquals("passkey", r.human().method());
    assertNull(r.human().issuer());

    List<Recorded> reqs = at("/siteverify");
    assertEquals(1, reqs.size(), "exactly one hit");
    JsonObject body = reqs.get(0).body();
    assertEquals(
        Set.of("secret", "response", "idempotency_key"),
        body.keySet(),
        "remoteip key omitted when absent");
    assertEquals(SECRET, body.get("secret").getAsString());
    assertEquals("test-token", body.get("response").getAsString());
    assertDoesNotThrow(() -> UUID.fromString(body.get("idempotency_key").getAsString()));
  }

  @Test
  @Order(2)
  void remoteipIncludedWhenProvided() {
    KrynoxCaptcha k = new KrynoxCaptcha(SECRET, base + "/sv-remoteip", Duration.ofSeconds(2));
    assertTrue(k.verify("test-token", "203.0.113.9").success());
    JsonObject body = at("/sv-remoteip").get(0).body();
    assertEquals(Set.of("secret", "response", "remoteip", "idempotency_key"), body.keySet());
    assertEquals("203.0.113.9", body.get("remoteip").getAsString());
  }

  @Test
  @Order(3)
  void retriesOn500WithSameIdempotencyKey() {
    KrynoxCaptcha k = new KrynoxCaptcha(SECRET, base + "/retry500", Duration.ofSeconds(2));
    KrynoxCaptcha.Result r = k.verify("tok");
    assertTrue(r.success());
    assertEquals(0.91, r.score().doubleValue(), 1e-9);

    List<Recorded> reqs = at("/retry500");
    assertEquals(2, reqs.size(), "exactly two hits");
    String k1 = reqs.get(0).body().get("idempotency_key").getAsString();
    String k2 = reqs.get(1).body().get("idempotency_key").getAsString();
    assertEquals(k1, k2, "same idempotency key on both attempts");
    assertDoesNotThrow(() -> UUID.fromString(k1));
  }

  @Test
  @Order(4)
  void retriesOn429WithSameIdempotencyKey() {
    KrynoxCaptcha k = new KrynoxCaptcha(SECRET, base + "/retry429", Duration.ofSeconds(2));
    assertTrue(k.verify("tok").success());

    List<Recorded> reqs = at("/retry429");
    assertEquals(2, reqs.size(), "exactly two hits");
    assertEquals(
        reqs.get(0).body().get("idempotency_key").getAsString(),
        reqs.get(1).body().get("idempotency_key").getAsString(),
        "same idempotency key on both attempts");
  }

  @Test
  @Order(5)
  void exhaustedRetriesYieldRequestFailed() {
    KrynoxCaptcha k = new KrynoxCaptcha(SECRET, base + "/exhaust", Duration.ofSeconds(2));
    KrynoxCaptcha.Result r = k.verify("tok");
    assertFalse(r.success());
    assertEquals(List.of(KrynoxCaptcha.ErrorCode.REQUEST_FAILED), r.errorCodes());
    assertEquals(3, at("/exhaust").size(), "initial attempt + 2 retries");
  }

  @Test
  @Order(6)
  void parsesApiFailureBody() {
    KrynoxCaptcha k = new KrynoxCaptcha(SECRET, base + "/fail", Duration.ofSeconds(2));
    KrynoxCaptcha.Result r = k.verify("tok");
    assertFalse(r.success());
    assertEquals(List.of("invalid-input-response"), r.errorCodes());
    assertEquals(List.of(), r.reasons());
  }

  @Test
  @Order(7)
  void classifyHitsClassifyEndpoint() {
    KrynoxCaptcha k = new KrynoxCaptcha(SECRET, base + "/siteverify", Duration.ofSeconds(2));
    KrynoxCaptcha.Classification c = k.classify("cheap pills, buy now", "203.0.113.9");
    assertTrue(c.ok());
    assertEquals(0.55, c.score().doubleValue(), 1e-9);
    assertEquals("NEUTRAL", c.classification());
    assertEquals(List.of("risky-ip"), c.reasons());
    assertFalse(c.blocked());
    assertEquals(List.of(), c.errorCodes());

    List<Recorded> reqs = at("/classify");
    assertEquals(1, reqs.size(), "/classify hit exactly once");
    JsonObject body = reqs.get(0).body();
    assertEquals(Set.of("secret", "text", "ip"), body.keySet());
    assertEquals("cheap pills, buy now", body.get("text").getAsString());
    assertEquals("203.0.113.9", body.get("ip").getAsString());
  }

  @Test
  @Order(8)
  void feedbackHitsFeedbackEndpoint() {
    KrynoxCaptcha k = new KrynoxCaptcha(SECRET, base + "/siteverify", Duration.ofSeconds(2));
    KrynoxCaptcha.Feedback f = k.feedback("human", "203.0.113.9", null);
    assertTrue(f.ok());
    assertTrue(f.corrected());

    List<Recorded> reqs = at("/feedback");
    assertEquals(1, reqs.size(), "/feedback hit exactly once");
    JsonObject body = reqs.get(0).body();
    assertEquals(Set.of("secret", "label", "ip"), body.keySet(), "null note omitted");
    assertEquals("human", body.get("label").getAsString());
  }

  @Test
  @Order(9)
  void timeoutYieldsRequestFailed() {
    KrynoxCaptcha k = new KrynoxCaptcha(SECRET, base + "/slow", Duration.ofMillis(300), 0);
    long t0 = System.nanoTime();
    KrynoxCaptcha.Result r = k.verify("tok");
    long elapsedMs = (System.nanoTime() - t0) / 1_000_000;
    assertFalse(r.success());
    assertEquals(List.of(KrynoxCaptcha.ErrorCode.REQUEST_FAILED), r.errorCodes());
    assertTrue(elapsedMs < 1400, "cut off by the request timeout, not the 1.5 s slow handler");
  }

  @Test
  @Order(10)
  void classifyFieldsSendsTheMapAsAJsonObject() {
    KrynoxCaptcha k = new KrynoxCaptcha(SECRET, base + "/siteverify", Duration.ofSeconds(2));
    // LinkedHashMap: the assertion below pins the serialized body byte-for-byte.
    Map<String, String> fields = new LinkedHashMap<>();
    fields.put("name", "Ada");
    fields.put("message", "cheap pills, buy now");
    KrynoxCaptcha.Classification c = k.classifyFields(fields, "203.0.113.9");
    assertTrue(c.ok());
    assertEquals("NEUTRAL", c.classification());

    List<Recorded> reqs = at("/classify");
    assertEquals(2, reqs.size(), "second /classify hit");
    Recorded req = reqs.get(1);
    assertEquals(Set.of("secret", "fields", "ip"), req.body().keySet());
    assertEquals(
        "{\"secret\":\""
            + SECRET
            + "\",\"fields\":{\"name\":\"Ada\",\"message\":\"cheap pills, buy now\"},"
            + "\"ip\":\"203.0.113.9\"}",
        req.raw(),
        "Map converts to the same JSON body the old JsonObject overload produced");
  }

  @Test
  @Order(11)
  void deriveReplacesTheSiteverifySuffixEvenWithATrailingSlash() {
    KrynoxCaptcha k = new KrynoxCaptcha(SECRET, base + "/siteverify/", Duration.ofSeconds(2), 0);
    assertTrue(k.classify("spam", null).ok());
    assertTrue(k.feedback("bot", null, null).ok());
    assertEquals(3, at("/classify").size(), "trailing slash still collapses to /classify");
    assertEquals(2, at("/feedback").size(), "trailing slash still collapses to /feedback");
  }

  @Test
  @Order(12)
  void deriveAppendsToABaseEndpoint() {
    for (String endpoint : List.of(base + "/base", base + "/base/")) {
      KrynoxCaptcha k = new KrynoxCaptcha(SECRET, endpoint, Duration.ofSeconds(2), 0);
      assertTrue(k.classify("spam", null).ok(), endpoint);
      assertTrue(k.feedback("bot", null, null).ok(), endpoint);
    }
    assertEquals(2, at("/base/classify").size());
    assertEquals(2, at("/base/feedback").size());
    assertEquals(0, at("/base").size(), "a base endpoint is never POSTed a classify payload");
  }

  @Test
  @Order(13)
  void versionConstantMatchesThePom() throws IOException {
    String pom = Files.readString(Path.of("pom.xml"), StandardCharsets.UTF_8);
    Matcher m =
        Pattern.compile(
                "<artifactId>krynox-captcha</artifactId>\\s*<version>([^<]+)</version>")
            .matcher(pom);
    assertTrue(m.find(), "found the project version in pom.xml");
    assertEquals(m.group(1), KrynoxCaptcha.VERSION, "VERSION must track pom.xml");
  }

  @Test
  @Order(20)
  void userAgentSentOnEveryRequestAndNoHoneypotOrSitekey() {
    assertEquals("krynox-captcha-java/0.1.0", KrynoxCaptcha.USER_AGENT);
    synchronized (recorded) {
      assertFalse(recorded.isEmpty(), "requests were recorded");
      for (Recorded req : recorded) {
        assertEquals(
            KrynoxCaptcha.USER_AGENT, req.userAgent(), "User-Agent on " + req.path());
        assertFalse(req.raw().contains("honeypot"), "no honeypot field ever sent");
        assertFalse(req.raw().contains("sitekey"), "no sitekey field ever sent");
      }
    }
  }
}
