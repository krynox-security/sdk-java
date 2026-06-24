package id.krynox.captcha;

import com.google.gson.Gson;
import com.google.gson.JsonObject;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

/**
 * Krynox Captcha — official server-side verification SDK (Java).
 *
 * <pre>{@code
 * KrynoxCaptcha krynox = new KrynoxCaptcha(System.getenv("KRYNOX_SECRET"));
 * KrynoxCaptcha.Result r = krynox.verify(token, request.getRemoteAddr());
 * if (!r.success()) return;                 // reject
 * if ("high".equals(r.risk())) {            // add friction
 *   // email verification, manual review, ...
 * }
 * }</pre>
 */
public final class KrynoxCaptcha {

  public static final String DEFAULT_ENDPOINT = "https://api.krynox.id/siteverify";

  private static final HttpClient CLIENT = HttpClient.newHttpClient();
  private static final Gson GSON = new Gson();

  private final String secret;
  private final String endpoint;
  private final Duration timeout;

  /** Outcome of a verification. */
  public record Result(
      boolean success,
      Double score,
      String risk,
      String hostname,
      String challengeTs,
      List<String> errorCodes) {}

  /** Outcome of a feedback report. */
  public record Feedback(boolean ok, boolean corrected) {}

  public KrynoxCaptcha(String secret) {
    this(secret, DEFAULT_ENDPOINT, Duration.ofSeconds(5));
  }

  public KrynoxCaptcha(String secret, String endpoint, Duration timeout) {
    if (secret == null || secret.isEmpty()) {
      throw new IllegalArgumentException("KrynoxCaptcha: secret key is required");
    }
    this.secret = secret;
    this.endpoint = endpoint;
    this.timeout = timeout;
  }

  /** Verify a captcha response token from the widget. */
  public Result verify(String response, String remoteip) {
    if (response == null || response.isEmpty()) {
      return new Result(false, null, null, null, null, List.of("missing-input-response"));
    }
    JsonObject body = new JsonObject();
    body.addProperty("secret", secret);
    body.addProperty("response", response);
    if (remoteip != null) body.addProperty("remoteip", remoteip);

    JsonObject data = post(endpoint, body);
    if (data == null) {
      return new Result(false, null, null, null, null, List.of("request-failed"));
    }
    return new Result(
        data.has("success") && data.get("success").getAsBoolean(),
        num(data, "score"),
        str(data, "risk"),
        str(data, "hostname"),
        str(data, "challenge_ts"),
        arr(data, "error-codes"));
  }

  /** Verify with no client IP. */
  public Result verify(String response) {
    return verify(response, null);
  }

  /**
   * Report detection-quality feedback ("human" | "bot"). Flagging an auto-blocked IP as
   * "human" un-blocks it server-side (false-positive correction).
   */
  public Feedback feedback(String label, String ip, String note) {
    String fb = endpoint.replaceFirst("/siteverify$", "/feedback");
    JsonObject body = new JsonObject();
    body.addProperty("secret", secret);
    body.addProperty("label", label);
    if (ip != null) body.addProperty("ip", ip);
    if (note != null) body.addProperty("note", note);

    JsonObject data = post(fb, body);
    if (data == null) return new Feedback(false, false);
    return new Feedback(
        data.has("ok") && data.get("ok").getAsBoolean(),
        data.has("corrected") && data.get("corrected").getAsBoolean());
  }

  private JsonObject post(String url, JsonObject body) {
    try {
      HttpRequest req =
          HttpRequest.newBuilder(URI.create(url))
              .timeout(timeout)
              .header("content-type", "application/json")
              .POST(HttpRequest.BodyPublishers.ofString(body.toString()))
              .build();
      HttpResponse<String> res = CLIENT.send(req, HttpResponse.BodyHandlers.ofString());
      return GSON.fromJson(res.body(), JsonObject.class);
    } catch (Exception e) {
      return null;
    }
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
