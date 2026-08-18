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
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Guards the cached-{@link Mac} hot path in {@link HashSensitiveFunction}.
 *
 * <p>Reusing one engine across rows is only correct because {@code Mac.doFinal} resets
 * itself to the post-init state. If that ever stops holding -- or if the engine is
 * accidentally shared across instances or threads -- digests go wrong <em>silently</em>,
 * which the seven single-shot assertions in {@code HashSensitiveFunctionTest} cannot see.
 *
 * <p>All secrets and inputs here are throwaway dummy values.
 */
class HashSensitiveFunctionReuseTest {

    private static final String SECRET = "unit-test-secret";
    private static final String OTHER_SECRET = "unit-test-secret-2";
    private static final String ALGORITHM = "HmacSHA256";

    @Test
    @DisplayName("1000 consecutive rows on one instance all match an independent reference")
    void repeatedEvalDoesNotLeakEngineState() throws Exception {
        HashSensitiveFunction fn = new HashSensitiveFunction(SECRET);
        for (int i = 0; i < 1000; i++) {
            // Vary the length so a stale internal buffer would show up.
            String in = "dummy-user-" + i + "-" + "x".repeat(i % 97);
            assertEquals(referenceHmac(SECRET, in), fn.eval(in),
                    "digest diverged on row " + i);
        }
    }

    @Test
    @DisplayName("eight threads sharing one instance all produce reference digests")
    void concurrentEvalIsThreadSafe() throws Exception {
        HashSensitiveFunction fn = new HashSensitiveFunction(SECRET);
        int threads = 8;
        int rows = 1000;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        try {
            List<Callable<String>> jobs = new ArrayList<>();
            for (int t = 0; t < threads; t++) {
                final int tid = t;
                jobs.add(() -> {
                    for (int i = 0; i < rows; i++) {
                        String in = "dummy-" + tid + "-" + i;
                        String got = fn.eval(in);
                        String want = referenceHmac(SECRET, in);
                        if (!want.equals(got)) {
                            return "thread " + tid + " row " + i + " diverged";
                        }
                    }
                    return null;
                });
            }
            for (Future<String> f : pool.invokeAll(jobs)) {
                assertEquals(null, f.get(), "concurrent digest mismatch");
            }
        } finally {
            pool.shutdown();
            assertTrue(pool.awaitTermination(30, TimeUnit.SECONDS), "pool did not terminate");
        }
    }

    @Test
    @DisplayName("two instances with different secrets do not share an engine")
    void instancesDoNotShareAnEngine() throws Exception {
        HashSensitiveFunction a = new HashSensitiveFunction(SECRET);
        HashSensitiveFunction b = new HashSensitiveFunction(OTHER_SECRET);
        String in = "dummy-user-id";
        assertEquals(referenceHmac(SECRET, in), a.eval(in));
        assertEquals(referenceHmac(OTHER_SECRET, in), b.eval(in));
        assertNotEquals(a.eval(in), b.eval(in));
        // Interleave to catch a static/shared engine that latches the last key used.
        for (int i = 0; i < 50; i++) {
            assertEquals(referenceHmac(SECRET, in), a.eval(in), "instance a drifted at " + i);
            assertEquals(referenceHmac(OTHER_SECRET, in), b.eval(in), "instance b drifted at " + i);
        }
    }

    @Test
    @DisplayName("close() releases the engine and eval then returns null")
    void closeReleasesTheEngine() {
        HashSensitiveFunction fn = new HashSensitiveFunction(SECRET);
        assertEquals(64, fn.eval("dummy-user-id").length());
        fn.close();
        assertEquals(null, fn.eval("dummy-user-id"),
                "a closed function must fail closed rather than hash with a stale key");
    }

    private static String referenceHmac(String secret, String input) throws Exception {
        Mac mac = Mac.getInstance(ALGORITHM);
        mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), ALGORITHM));
        byte[] digest = mac.doFinal(input.getBytes(StandardCharsets.UTF_8));
        StringBuilder sb = new StringBuilder(digest.length * 2);
        for (byte b : digest) {
            sb.append(Character.forDigit((b >> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }
}
