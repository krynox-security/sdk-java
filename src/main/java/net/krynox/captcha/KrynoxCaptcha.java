package net.krynox.captcha;

import com.google.gson.Gson;
import com.google.gson.JsonObject;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Krynox Captcha — official server-side verification SDK (Java).
 *
 * <pre>{@code
 * KrynoxCaptcha krynox = new KrynoxCaptcha(System.getenv("KRYNOX_SECRET"));
 * KrynoxCaptcha.Result r = krynox.verify(token, request.getRemoteAddr());
 * if (!r.success()) return;                              // reject
 * if ("high".equals(r.risk()) || r.reasons().contains("tor-exit")) {
 *   // add friction: email verification, manual review, ...
 * }
 * }</pre>
 */
public final class KrynoxCaptcha {

  public static final String DEFAULT_ENDPOINT = "https://api.krynox.net/siteverify";

  /** Package version — kept in lockstep with pom.xml (asserted by a test). */
  public static final String VERSION = "0.1.0";

  /** Sent as {@code User-Agent} on every request, so the API can attribute traffic to SDK + version. */
  public static final String USER_AGENT = "krynox-captcha-java/" + VERSION;

  /** Machine-readable error codes returned by the API + SDK transport. */
  public static final class ErrorCode {
    public static final String MISSING_RESPONSE = "missing-input-response";
    public static final String INVALID_RESPONSE = "invalid-input-response";
    public static final String INVALID_SECRET = "invalid-input-secret";
    public static final String RATE_LIMITED = "rate-limited";
    public static final String TIMEOUT = "timeout";
    public static final String REQUEST_FAILED = "request-failed";

    private ErrorCode() {}
  }

  private static final HttpClient CLIENT = HttpClient.newHttpClient();
  private static final Gson GSON = new Gson();

  private final String secret;
  private final String endpoint;
  private final Duration timeout;
  private final int retries;

  /** A cryptographically verified AI agent (Web Bot Auth), when forwarded. */
  public record Agent(boolean verified, String name, boolean allowlisted) {}

  /** A device-attested real human (Private Access Token), when forwarded. */
  public record Human(boolean attested, String method, String issuer) {}

  /** Outcome of a verification. */
  public record Result(
      boolean success,
      Double score,
      String risk,
      String hostname,
      String challengeTs,
      List<String> errorCodes,
      List<String> reasons,
      Agent agent,
      Human human,
      String action,
      String cdata) {}

  /** Outcome of a feedback report. */
  public record Feedback(boolean ok, boolean corrected) {}

  /** Outcome of a content classification. */
  public record Classification(
      boolean ok,
      Double score,
      String classification,
      List<String> reasons,
      boolean blocked,
      List<String> errorCodes) {}

  public KrynoxCaptcha(String secret) {
    this(secret, DEFAULT_ENDPOINT, Duration.ofSeconds(5), 2);
  }

  public KrynoxCaptcha(String secret, String endpoint, Duration timeout) {
    this(secret, endpoint, timeout, 2);
  }

  public KrynoxCaptcha(String secret, String endpoint, Duration timeout, int retries) {
    if (secret == null || secret.isEmpty()) {
      throw new IllegalArgumentException("KrynoxCaptcha: secret key is required");
    }
    this.secret = secret;
    this.endpoint = endpoint;
    this.timeout = timeout;
    this.retries = retries;
  }

  /** Verify a captcha response token from the widget. */
  public Result verify(String response, String remoteip) {
    return verify(response, remoteip, null);
  }

  /** Verify with no client IP. */
  public Result verify(String response) {
    return verify(response, null, null);
  }

  /** Verify, supplying an explicit idempotency key (else one is generated when retries {@literal >} 0). */
  public Result verify(String response, String remoteip, String idempotencyKey) {
    if (response == null || response.isEmpty()) {
      return failed(ErrorCode.MISSING_RESPONSE);
    }
    JsonObject body = new JsonObject();
    body.addProperty("secret", secret);
    body.addProperty("response", response);
    if (remoteip != null) body.addProperty("remoteip", remoteip);
    // A token is single-use, so a retried verify carries an idempotency key — the server returns the
    // first outcome instead of failing the now-consumed token.
    String key = idempotencyKey != null ? idempotencyKey : (retries > 0 ? UUID.randomUUID().toString() : null);
    if (key != null) body.addProperty("idempotency_key", key);

    JsonObject data = post(endpoint, body);
    if (data == null) {
      return failed(ErrorCode.REQUEST_FAILED);
    }
    return new Result(
        data.has("success") && data.get("success").getAsBoolean(),
        num(data, "score"),
        str(data, "risk"),
        str(data, "hostname"),
        str(data, "challenge_ts"),
        arr(data, "error-codes"),
        arr(data, "reasons"),
        agent(data),
        human(data),
        str(data, "action"),
        str(data, "cdata"));
  }

  /**
   * Report detection-quality feedback ("human" | "bot"). Flagging an auto-blocked IP as "human"
   * un-blocks it server-side (false-positive correction).
   */
  public Feedback feedback(String label, String ip, String note) {
    JsonObject body = new JsonObject();
    body.addProperty("secret", secret);
    body.addProperty("label", label);
    if (ip != null) body.addProperty("ip", ip);
    if (note != null) body.addProperty("note", note);

    JsonObject data = post(derive("/feedback"), body);
    if (data == null) return new Feedback(false, false);
    return new Feedback(
        data.has("ok") && data.get("ok").getAsBoolean(),
        data.has("corrected") && data.get("corrected").getAsBoolean());
  }

  /** Score a content string for spam/abuse. */
  public Classification classify(String text, String ip) {
    JsonObject body = new JsonObject();
    body.addProperty("secret", secret);
    if (text != null) body.addProperty("text", text);
    if (ip != null) body.addProperty("ip", ip);
    return classifyResult(post(derive("/classify"), body));
  }

  /**
   * Score a map of form fields for spam/abuse. The data plane joins the field values into one
   * document, so values are plain strings.
   */
  public Classification classifyFields(Map<String, String> fields, String ip) {
    JsonObject body = new JsonObject();
    body.addProperty("secret", secret);
    if (fields != null) {
      JsonObject json = new JsonObject();
      fields.forEach(json::addProperty);
      body.add("fields", json);
    }
    if (ip != null) body.addProperty("ip", ip);
    return classifyResult(post(derive("/classify"), body));
  }

  private Classification classifyResult(JsonObject data) {
    if (data == null) {
      return new Classification(false, null, null, List.of(), false, List.of(ErrorCode.REQUEST_FAILED));
    }
    return new Classification(
        data.has("ok") && data.get("ok").getAsBoolean(),
        num(data, "score"),
        str(data, "classification"),
        arr(data, "reasons"),
        data.has("blocked") && data.get("blocked").getAsBoolean(),
        arr(data, "error-codes"));
  }

  private Result failed(String code) {
    return new Result(false, null, null, null, null, List.of(code), List.of(), null, null, null, null);
  }

  /**
   * Derive a sibling endpoint ("/classify", "/feedback") from the configured verify endpoint. An
   * endpoint ending in {@code /siteverify} (a trailing slash is ignored) has that suffix replaced;
   * anything else is treated as a base URL and the path is appended.
   */
  private String derive(String path) {
    String base = endpoint.endsWith("/") ? endpoint.substring(0, endpoint.length() - 1) : endpoint;
    if (base.endsWith("/siteverify")) {
      base = base.substring(0, base.length() - "/siteverify".length());
    }
    return base + path;
  }

  /** POST JSON, retrying transient failures (network / 429 / 5xx). Returns the parsed body or null. */
  private JsonObject post(String url, JsonObject body) {
    HttpRequest req =
        HttpRequest.newBuilder(URI.create(url))
            .timeout(timeout)
            .header("content-type", "application/json")
            .header("user-agent", USER_AGENT)
            .POST(HttpRequest.BodyPublishers.ofString(body.toString()))
            .build();
    for (int attempt = 0; attempt <= retries; attempt++) {
      try {
        HttpResponse<String> res = CLIENT.send(req, HttpResponse.BodyHandlers.ofString());
        int status = res.statusCode();
        if ((status == 429 || status >= 500) && attempt < retries) {
          sleep(attempt);
          continue;
        }
        return GSON.fromJson(res.body(), JsonObject.class);
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
        return null;
      } catch (Exception e) {
        if (attempt >= retries) return null;
        sleep(attempt);
      }
    }
    return null;
  }

  private static void sleep(int attempt) {
    try {
      Thread.sleep(Math.min(1000L, 100L * (1L << attempt)));
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
    }
  }

  private static Agent agent(JsonObject data) {
    if (!data.has("agent") || !data.get("agent").isJsonObject()) return null;
    JsonObject a = data.getAsJsonObject("agent");
    return new Agent(
        a.has("verified") && a.get("verified").getAsBoolean(),
        str(a, "name"),
        a.has("allowlisted") && a.get("allowlisted").getAsBoolean());
  }

  private static Human human(JsonObject data) {
    if (!data.has("human") || !data.get("human").isJsonObject()) return null;
    JsonObject h = data.getAsJsonObject("human");
    return new Human(
        h.has("attested") && h.get("attested").getAsBoolean(), str(h, "method"), str(h, "issuer"));
  }

  private static String str(JsonObject o, String k) {
    return o.has(k) && !o.get(k).isJsonNull() ? o.get(k).getAsString() : null;
  }

  private static Double num(JsonObject o, String k) {
    return o.has(k) && !o.get(k).isJsonNull() ? o.get(k).getAsDouble() : null;
  }

  private static List<String> arr(JsonObject o, String k) {
    if (!o.has(k) || !o.get(k).isJsonArray()) return List.of();
    List<String> out = new ArrayList<>();
    o.getAsJsonArray(k).forEach(e -> out.add(e.getAsString()));
    return out;
  }
}
