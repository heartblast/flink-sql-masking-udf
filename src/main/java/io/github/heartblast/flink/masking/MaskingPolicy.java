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
package io.github.heartblast.flink.masking;

/**
 * Central place for masking policy constants.
 *
 * <p>Kept separate from {@link MaskingPatterns} (regex) and {@link MaskingUtils}
 * (mechanics) so that "how much to reveal" decisions live in one auditable file.
 */
public final class MaskingPolicy {

    private MaskingPolicy() {
    }

    /** Character used to hide a single sensitive digit/char. */
    public static final char MASK_CHAR = '*';

    /** Token that replaces the final octet of an IPv4 address. */
    public static final String IP_LAST_OCTET_MASK = "xxx";

    /** Number of leading local-part characters kept for an email address. */
    public static final int EMAIL_KEEP_LOCAL = 2;

    /** Fixed mask appended after the kept local-part characters of an email. */
    public static final String EMAIL_MASK = "****";

    /** Card numbers keep this many leading digits. */
    public static final int CARD_KEEP_START = 4;

    /** Card numbers keep this many trailing digits. */
    public static final int CARD_KEEP_END = 4;

    /** Account-number candidates keep this many leading digits. */
    public static final int ACCOUNT_KEEP_START = 3;

    /** Account-number candidates keep this many trailing digits. */
    public static final int ACCOUNT_KEEP_END = 3;

    /**
     * Whether {@code mask_card_no} / {@code mask_sensitive} require a valid Luhn
     * checksum before masking a card-number candidate.
     *
     * <p>Default is {@code false}: masking a false positive is safe (it only hides
     * data), whereas requiring Luhn would let malformed-but-real card numbers leak.
     * A Luhn helper is still exposed via {@link MaskingUtils#isLuhnValid(String)}
     * for callers that want stricter behaviour. See README "False positives".
     */
    public static final boolean CARD_REQUIRE_LUHN = false;

    /**
     * Job-parameter / configuration key that supplies the HMAC secret used by
     * {@code hash_sensitive}. The secret is never hard-coded; see SECURITY.md.
     */
    public static final String HMAC_SECRET_PARAM = "flink.masking.hmac.secret";
}
