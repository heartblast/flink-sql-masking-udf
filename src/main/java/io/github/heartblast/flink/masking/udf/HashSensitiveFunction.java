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

import io.github.heartblast.flink.masking.MaskingPolicy;
import java.nio.charset.StandardCharsets;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.apache.flink.table.functions.FunctionContext;
import org.apache.flink.table.functions.ScalarFunction;

/**
 * Flink SQL UDF {@code hash_sensitive}: produces a stable, non-reversible
 * HMAC-SHA256 token for a value so that repeated access by the same identifier can
 * be correlated without storing the raw sensitive data.
 *
 * <p>The secret key is read from the job parameter
 * {@value io.github.heartblast.flink.masking.MaskingPolicy#HMAC_SECRET_PARAM} via
 * {@link FunctionContext#getJobParameter(String, String)} in {@link #open}. It is
 * never hard-coded (see SECURITY.md). If no secret is configured, {@code eval}
 * returns {@code null} rather than hashing with a default/empty key -- an
 * unkeyed hash of PII would itself be a de-anonymisation risk.
 *
 * <p>The raw input is never logged.
 *
 * <pre>{@code
 * CREATE TEMPORARY SYSTEM FUNCTION hash_sensitive
 *   AS 'io.github.heartblast.flink.masking.udf.HashSensitiveFunction' LANGUAGE JAVA;
 *
 * -- supply the secret, e.g. via SQL Client:
 * SET 'pipeline.global-job-parameters' = 'flink.masking.hmac.secret:CHANGE_ME';
 * }</pre>
 *
 * Stateless with respect to input; the configured key is immutable after {@code open}.
 */
public class HashSensitiveFunction extends ScalarFunction {

    private static final String HMAC_ALGORITHM = "HmacSHA256";

    /** Configured key material; {@code null} until a non-empty secret is supplied. */
    private transient byte[] secretKey;

    /** Required no-arg constructor for the Flink runtime. */
    public HashSensitiveFunction() {
    }

    /** Test-only constructor that injects the secret without a {@link FunctionContext}. */
    HashSensitiveFunction(String secret) {
        applySecret(secret);
    }

    @Override
    public void open(FunctionContext context) {
        applySecret(context.getJobParameter(MaskingPolicy.HMAC_SECRET_PARAM, ""));
    }

    private void applySecret(String secret) {
        if (secret == null || secret.isEmpty()) {
            secretKey = null;
        } else {
            secretKey = secret.getBytes(StandardCharsets.UTF_8);
        }
    }

    public String eval(String input) {
        if (input == null) {
            return null;
        }
        if (input.isEmpty()) {
            return "";
        }
        if (secretKey == null) {
            // No key configured: refuse to emit an unkeyed (guessable) hash of PII.
            return null;
        }
        try {
            // Mac is not thread-safe, so a fresh instance is created per call.
            Mac mac = Mac.getInstance(HMAC_ALGORITHM);
            mac.init(new SecretKeySpec(secretKey, HMAC_ALGORITHM));
            byte[] digest = mac.doFinal(input.getBytes(StandardCharsets.UTF_8));
            return toHex(digest);
        } catch (Exception e) {
            // Defensive: never include the raw input in the failure path.
            return null;
        }
    }

    private static String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(Character.forDigit((b >> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }
}
