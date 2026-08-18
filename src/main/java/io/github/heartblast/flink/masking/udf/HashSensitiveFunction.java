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
import java.security.GeneralSecurityException;
import java.util.HexFormat;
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
 * The engine is cached per instance and per thread, so the class stays thread-safe.
 */
public class HashSensitiveFunction extends ScalarFunction {

    private static final String HMAC_ALGORITHM = "HmacSHA256";

    /** Lower-case hex, byte-identical to the previous {@code Character.forDigit} loop. */
    private static final HexFormat HEX = HexFormat.of();

    /**
     * Per-instance, per-thread HMAC engine. {@code Mac.getInstance} walks the JCA provider
     * list and reflectively constructs the SPI, and {@code init} recomputes the ipad/opad
     * key schedule; doing both per row dominated the cost of hashing a short identifier.
     * {@code Mac.doFinal} resets itself back to the post-init state, so one engine can be
     * reused for every row.
     *
     * <p><b>Must not be static:</b> two instances opened with different secrets would then
     * share one engine and emit digests under the wrong key.
     *
     * <p><b>Must be transient:</b> {@link ScalarFunction} is serialized to the cluster and
     * neither {@link Mac} nor {@link ThreadLocal} is {@code Serializable}; {@link #open} on
     * the task side rebuilds it.
     */
    private transient ThreadLocal<Mac> macTl;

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
            macTl = null;
            return;
        }
        final byte[] key = secret.getBytes(StandardCharsets.UTF_8);
        try {
            newMac(key);
        } catch (GeneralSecurityException e) {
            // WHY not rethrow: today this failure surfaces per row inside eval, which
            // returns null. Throwing from open() would kill the job instead, changing
            // behaviour. Fail closed the same way and never surface the key or the input.
            macTl = null;
            return;
        }
        macTl = ThreadLocal.withInitial(() -> {
            try {
                return newMac(key);
            } catch (GeneralSecurityException e) {
                return null;
            }
        });
    }

    private static Mac newMac(byte[] key) throws GeneralSecurityException {
        Mac mac = Mac.getInstance(HMAC_ALGORITHM);
        mac.init(new SecretKeySpec(key, HMAC_ALGORITHM));
        return mac;
    }

    public String eval(String input) {
        if (input == null) {
            return null;
        }
        if (input.isEmpty()) {
            return "";
        }
        ThreadLocal<Mac> tl = macTl;
        if (tl == null) {
            // No key configured: refuse to emit an unkeyed (guessable) hash of PII.
            return null;
        }
        Mac mac = tl.get();
        if (mac == null) {
            return null;
        }
        try {
            return HEX.formatHex(mac.doFinal(input.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            // WHY reset: doFinal() only self-resets on the success path. A partially fed
            // engine would silently poison the next row's digest. Never include the raw
            // input or key material in the failure path.
            try {
                mac.reset();
            } catch (RuntimeException ignored) {
                // Engine is unusable; the next row will fail the same way and return null.
            }
            return null;
        }
    }

    @Override
    public void close() {
        if (macTl != null) {
            // Drop the key schedule from the task thread's ThreadLocalMap.
            macTl.remove();
            macTl = null;
        }
    }
}
