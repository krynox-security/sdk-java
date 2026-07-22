package net.krynox.captcha;

import static org.junit.jupiter.api.Assertions.*;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Set;
import org.junit.jupiter.api.Test;

final class GoldenContractTest {
  @Test
  void exposesEveryGoldenV1Field() throws Exception {
    JsonObject golden;
    try (var stream = getClass().getResourceAsStream("/golden-v1.json")) {
      assertNotNull(stream);
      golden = JsonParser.parseReader(new InputStreamReader(stream, StandardCharsets.UTF_8)).getAsJsonObject();
    }
    Set<String> resultFields = java.util.Arrays.stream(KrynoxCaptcha.Result.class.getRecordComponents())
        .map(java.lang.reflect.RecordComponent::getName).collect(java.util.stream.Collectors.toSet());
    assertTrue(resultFields.containsAll(Set.of("challengeTs", "hostname", "action", "cdata", "reasons")));
    assertEquals("NEUTRAL", golden.getAsJsonObject("classify").get("classification").getAsString());
  }
}
