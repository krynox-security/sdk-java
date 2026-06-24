# krynox-captcha (Java)

Official server-side verification SDK for **Krynox Captcha**. Java 17+, one small
dependency (Gson).

```xml
<dependency>
  <groupId>id.krynox</groupId>
  <artifactId>krynox-captcha</artifactId>
  <version>0.1.0</version>
</dependency>
```

```java
import id.krynox.captcha.KrynoxCaptcha;

KrynoxCaptcha krynox = new KrynoxCaptcha(System.getenv("KRYNOX_SECRET"));

// in your request handler
KrynoxCaptcha.Result r = krynox.verify(token, request.getRemoteAddr());
if (!r.success()) {
  response.sendError(400, "Captcha verification failed");
  return;
}
// optional: privacy-preserving risk hint
if ("high".equals(r.risk())) {
  // add friction (email verification, manual review, …)
}
```

### Feedback (false-positive correction)

```java
// a real user got blocked by mistake → un-block their IP
KrynoxCaptcha.Feedback fb = krynox.feedback("human", clientIp, "support ticket #1234");

// confirm a bot you let through
krynox.feedback("bot", suspiciousIp, null);
```

### API
- `new KrynoxCaptcha(secret)` or `new KrynoxCaptcha(secret, endpoint, Duration timeout)`
- `verify(response[, remoteip]) → Result`
- `feedback(label, ip, note) → Feedback` — `label` is `"human"` or `"bot"`

`Result`: `success()`, `score()`, `risk()`, `hostname()`, `challengeTs()`, `errorCodes()`

Self-hosting? Pass an endpoint like `https://captcha.your-domain/siteverify`.

MIT licensed. Docs: <https://krynox.id/docs>
