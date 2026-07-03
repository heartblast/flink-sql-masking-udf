/*
 * Copyright 2026 Seokbong Ha
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package io.github.heartblast.flink.masking.udf;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** All test data are dummy values only. Secrets used here are throwaway test keys. */
class HashSensitiveFunctionTest {

    private static final String SECRET = "unit-test-secret";

    // Package-private test constructor injects the key without a FunctionContext.
    private final HashSensitiveFunction fn = new HashSensitiveFunction(SECRET);

    @Test
    @DisplayName("produces a 64-char lower-case hex HMAC-SHA256 digest")
    void producesHexDigest() {
        String out = fn.eval("dummy-user-id");
        assertEquals(64, out.length());
        assertEquals(out.toLowerCase(Locale.ROOT), out);
    }

    @Test
    @DisplayName("matches an independent HMAC-SHA256 reference implementation")
    void matchesReference() throws Exception {
        String input = "dummy-user-id";
        assertEquals(referenceHmac(SECRET, input), fn.eval(input));
    }

    @Test
    @DisplayName("is deterministic for the same input")
    void deterministic() {
        assertEquals(fn.eval("same-value"), fn.eval("same-value"));
    }

    @Test
    @DisplayName("differs for different inputs")
    void differsForDifferentInput() {
        assertNotEquals(fn.eval("value-a"), fn.eval("value-b"));
    }

    @Test
    @DisplayName("returns null when no secret key is configured")
    void noKeyReturnsNull() {
        // Default (Flink) constructor without open() -> no key.
        assertNull(new HashSensitiveFunction().eval("dummy-user-id"));
    }

    @Test
    @DisplayName("null in -> null out")
    void nullInput() {
        assertNull(fn.eval(null));
    }

    @Test
    @DisplayName("empty in -> empty out")
    void emptyInput() {
        assertEquals("", fn.eval(""));
    }

    private static String referenceHmac(String secret, String input) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        byte[] digest = mac.doFinal(input.getBytes(StandardCharsets.UTF_8));
        StringBuilder sb = new StringBuilder(digest.length * 2);
        for (byte b : digest) {
            sb.append(Character.forDigit((b >> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }
}
