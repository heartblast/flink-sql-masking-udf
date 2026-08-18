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

import java.util.regex.Matcher;

/**
 * Core masking engine. Every UDF delegates here so the per-type rules live in a
 * single, unit-tested place and the combined {@link #maskAll(String)} reuses the
 * exact same logic as the individual functions.
 *
 * <p>All methods are static and stateless (thread-safe). On {@code null} input they
 * return {@code null}; on empty input they return {@code ""}. If a match is found
 * but fails validation (e.g. an implausible RRN date), the original text for that
 * match is left unchanged rather than mangled. No method logs its input, so a raw
 * sensitive value cannot leak through this class.
 *
 * <p><b>Shape of every masker.</b> Each type has a public entry point that checks the
 * {@code null}/empty contracts and then a cheap {@link MaskingUtils#prescan(String)}
 * gate, plus a package-private {@code *Unchecked} core that assumes those checks were
 * already made. {@link #maskAll(String)} runs the pre-scan once and calls the cores
 * directly, so a log line is scanned once instead of six times. When a gate is closed,
 * or when the regex finds nothing, the input is returned as-is -- no buffer, no copy.
 *
 * <p><b>Why the cores splice by offset instead of using
 * {@link Matcher#appendReplacement}.</b> {@code appendReplacement} allocates a temporary
 * buffer per match and re-parses the replacement text looking for {@code $} and
 * {@code \}, which forces every replacement to be materialised as a String first. Copying
 * the untouched span with {@code sb.append(input, from, to)} and writing the replacement
 * pieces straight into the same buffer skips all of that. It also removes the
 * {@link Matcher#quoteReplacement} calls, which were a provable identity here -- no
 * replacement this file can build contains {@code $} or {@code \} -- and which the manual
 * splice makes structurally impossible to need, since it never reinterprets the text.
 */
public final class SensitiveMasker {

    private SensitiveMasker() {
    }

    private static final char MASK = MaskingPolicy.MASK_CHAR;

    /**
     * Minimum separated-digit-run length that can still contain an RRN (6+7 digits) or a
     * card number (13-19 digits). See {@link MaskingUtils#prescan(String)}.
     */
    private static final int MIN_RUN_RRN_CARD = 13;

    /**
     * Minimum separated-digit-run length that can still contain a mobile number
     * (3+3+4 digits) or an account-number candidate (10-14 digits).
     */
    private static final int MIN_RUN_MOBILE_ACCOUNT = 10;

    /** Extra headroom for the maskers that make the text longer (email, IPv4). */
    private static final int GROWTH_HEADROOM = 16;

    // ------------------------------------------------------------------
    // Resident registration / foreigner registration number
    // ------------------------------------------------------------------

    public static String maskRrn(String input) {
        if (input == null) {
            return null;
        }
        if (input.isEmpty()) {
            return "";
        }
        if (MaskingUtils.looseRun(MaskingUtils.prescan(input)) < MIN_RUN_RRN_CARD) {
            return input;
        }
        return maskRrnUnchecked(input);
    }

    /** Precondition: {@code input} is non-null, non-empty and passed the RRN gate. */
    static String maskRrnUnchecked(String input) {
        Matcher m = MaskingPatterns.RRN.matcher(input);
        if (!m.find()) {
            // No match: returning the input is byte-identical to the appendTail-only
            // result, and skips a full-length buffer plus two copies of the row.
            return input;
        }
        StringBuilder sb = new StringBuilder(input.length());
        int last = 0;
        do {
            sb.append(input, last, m.start());
            if (isPlausibleRrnDate(input, m.start(1))) {
                // Validated candidate: mask every digit, keep the separator.
                MaskingUtils.appendMaskedDigits(sb, input, m.start(), m.end(), 0, 0, MASK);
            } else {
                // WHY keep the original: an implausible YYMMDD means this is probably just a
                // 13-digit number, and CLAUDE.md says to leave a format mismatch alone rather
                // than mangle it.
                sb.append(input, m.start(), m.end());
            }
            last = m.end();
        } while (m.find());
        sb.append(input, last, input.length());
        return sb.toString();
    }

    private static boolean isPlausibleRrnDate(String s, int off) {
        // RRN group(1) is exactly six ASCII digits (\d is ASCII-only without
        // UNICODE_CHARACTER_CLASS), so neither a range nor a parse failure is possible.
        int month = (s.charAt(off + 2) - '0') * 10 + (s.charAt(off + 3) - '0');
        int day = (s.charAt(off + 4) - '0') * 10 + (s.charAt(off + 5) - '0');
        return month >= 1 && month <= 12 && day >= 1 && day <= 31;
    }

    // ------------------------------------------------------------------
    // Mobile phone number
    // ------------------------------------------------------------------

    public static String maskMobile(String input) {
        if (input == null) {
            return null;
        }
        if (input.isEmpty()) {
            return "";
        }
        int scan = MaskingUtils.prescan(input);
        if (!MaskingUtils.hasMobilePrefix(scan)
                || MaskingUtils.looseRun(scan) < MIN_RUN_MOBILE_ACCOUNT) {
            return input;
        }
        return maskMobileUnchecked(input);
    }

    /** Precondition: {@code input} is non-null, non-empty and passed the mobile gate. */
    static String maskMobileUnchecked(String input) {
        Matcher m = MaskingPatterns.MOBILE.matcher(input);
        if (!m.find()) {
            return input;
        }
        StringBuilder sb = new StringBuilder(input.length());
        int last = 0;
        do {
            sb.append(input, last, m.start());
            sb.append(input, m.start(1), m.end(1));         // 01x prefix
            // Groups 2 and 4 are ([- ]?): they always participate and may just be empty.
            // Rewriting either as ([- ])? would make start(g) return -1 here.
            sb.append(input, m.start(2), m.end(2));         // separator
            for (int i = m.start(3); i < m.end(3); i++) {   // middle 3-4 digits
                sb.append(MASK);
            }
            sb.append(input, m.start(4), m.end(4));         // separator
            sb.append(input, m.start(5), m.end(5));         // last 4 digits
            last = m.end();
        } while (m.find());
        sb.append(input, last, input.length());
        return sb.toString();
    }

    // ------------------------------------------------------------------
    // Email address
    // ------------------------------------------------------------------

    public static String maskEmail(String input) {
        if (input == null) {
            return null;
        }
        if (input.isEmpty()) {
            return "";
        }
        return maskEmailUnchecked(input);
    }

    /**
     * Precondition: {@code input} is non-null and non-empty.
     *
     * <p><b>Why this drives the scan from '@' instead of calling {@code find()}.</b>
     * {@code Matcher.find()} retries at every offset of the row, and at each one the greedy
     * local-part class runs to the end of the surrounding token before failing to find a
     * '@' and backtracking a character at a time. That is quadratic in the length of any
     * alphanumeric run -- a JWT, a base64 body, a trace id -- and a single wide log line can
     * stall a subtask for milliseconds. Anchoring on '@' makes the work proportional to the
     * number of '@' characters instead, which is what a guard on {@code indexOf('@')} alone
     * cannot do: ECS and Logstash documents carry an {@code "@timestamp"} field on every
     * row, so that guard would never fire in the target pipeline.
     *
     * <p>The scan reproduces {@code find()} exactly. For an '@' at index {@code p}, any
     * match containing it must consist of local-part characters from its start up to
     * {@code p}, so the set of valid starts is the contiguous run {@code [s, p)} ending at
     * {@code p}, and {@code s} is its leftmost element -- what {@code find()} would have
     * settled on. Every start in that run shares the same domain half, so if {@code s}
     * fails they all fail and the whole run can be skipped. Both character classes exclude
     * '@', so a match can never span a second one; walking the '@' positions left to right
     * therefore yields matches in {@code find()} order, and resuming from the previous
     * match's end (the {@code s > copied} bound, plus {@code indexOf('@', copied)})
     * reproduces {@code find()}'s no-overlap rule. {@code EMAIL} has no anchor, boundary or
     * lookaround, so restricting the matcher to a region cannot change what it accepts.
     *
     * <p>{@code SensitiveMaskerDifferentialTest} and {@code MaskEmailAnchoredScanTest}
     * check this against the frozen {@code find()}-based implementation.
     */
    static String maskEmailUnchecked(String input) {
        int at = input.indexOf('@');
        // The pattern carries a mandatory literal '@' outside any optional group, and the
        // local-part class cannot produce one, so no '@' means no match is possible.
        if (at < 0) {
            return input;
        }
        final int n = input.length();
        Matcher m = null;
        StringBuilder sb = null;
        int copied = 0;                 // everything before this index is already in sb
        while (at >= 0) {
            int s = at;
            while (s > copied && MaskingUtils.isEmailLocalChar(input.charAt(s - 1))) {
                s--;
            }
            if (s < at) {               // the local part needs at least one character
                if (m == null) {
                    m = MaskingPatterns.EMAIL.matcher(input);
                }
                m.region(s, n);
                if (m.lookingAt()) {
                    // input[s, at) is all local-part characters, so 'at' is this match's
                    // separator; masking can lengthen the row, hence the buffer headroom.
                    int keep = Math.min(MaskingPolicy.EMAIL_KEEP_LOCAL, at - s);
                    if (sb == null) {
                        sb = new StringBuilder(n + GROWTH_HEADROOM);
                    }
                    sb.append(input, copied, s);
                    sb.append(input, s, s + keep);
                    sb.append(MaskingPolicy.EMAIL_MASK);
                    sb.append(input, at, m.end());          // '@' plus the whole domain
                    copied = m.end();
                    at = input.indexOf('@', copied);
                    continue;
                }
            }
            at = input.indexOf('@', at + 1);
        }
        // No match: returning the input is byte-identical to the appendTail-only result.
        return sb == null ? input : sb.append(input, copied, n).toString();
    }

    // ------------------------------------------------------------------
    // Card number
    // ------------------------------------------------------------------

    public static String maskCardNo(String input) {
        if (input == null) {
            return null;
        }
        if (input.isEmpty()) {
            return "";
        }
        if (MaskingUtils.looseRun(MaskingUtils.prescan(input)) < MIN_RUN_RRN_CARD) {
            return input;
        }
        return maskCardNoUnchecked(input);
    }

    /** Precondition: {@code input} is non-null, non-empty and passed the card gate. */
    static String maskCardNoUnchecked(String input) {
        Matcher m = MaskingPatterns.CARD.matcher(input);
        if (!m.find()) {
            return input;
        }
        StringBuilder sb = new StringBuilder(input.length());
        // Read the policy into a non-final local so the condition is evaluated at
        // runtime; using the constant directly would fold to a dead-code branch.
        boolean requireLuhn = MaskingPolicy.CARD_REQUIRE_LUHN;
        int last = 0;
        do {
            sb.append(input, last, m.start());
            // Group 1 currently spans the whole match; copying the (empty) margins keeps
            // this correct if the pattern ever grows a prefix or suffix around it.
            sb.append(input, m.start(), m.start(1));
            if (!requireLuhn || MaskingUtils.isLuhnValid(input, m.start(1), m.end(1))) {
                MaskingUtils.appendMaskedDigits(sb, input, m.start(1), m.end(1),
                        MaskingPolicy.CARD_KEEP_START, MaskingPolicy.CARD_KEEP_END, MASK);
            } else {
                // WHY keep the original: a candidate that fails the checksum is more likely
                // to be an unrelated digit run than a card number.
                sb.append(input, m.start(1), m.end(1));
            }
            sb.append(input, m.end(1), m.end());
            last = m.end();
        } while (m.find());
        sb.append(input, last, input.length());
        return sb.toString();
    }

    // ------------------------------------------------------------------
    // Account number candidate
    // ------------------------------------------------------------------

    public static String maskAccountNo(String input) {
        if (input == null) {
            return null;
        }
        if (input.isEmpty()) {
            return "";
        }
        if (MaskingUtils.looseRun(MaskingUtils.prescan(input)) < MIN_RUN_MOBILE_ACCOUNT) {
            return input;
        }
        return maskAccountNoUnchecked(input);
    }

    /** Precondition: {@code input} is non-null, non-empty and passed the account gate. */
    static String maskAccountNoUnchecked(String input) {
        Matcher m = MaskingPatterns.ACCOUNT.matcher(input);
        if (!m.find()) {
            return input;
        }
        StringBuilder sb = new StringBuilder(input.length());
        int last = 0;
        do {
            sb.append(input, last, m.start());
            sb.append(input, m.start(), m.start(1));
            MaskingUtils.appendMaskedDigits(sb, input, m.start(1), m.end(1),
                    MaskingPolicy.ACCOUNT_KEEP_START, MaskingPolicy.ACCOUNT_KEEP_END, MASK);
            sb.append(input, m.end(1), m.end());
            last = m.end();
        } while (m.find());
        sb.append(input, last, input.length());
        return sb.toString();
    }

    // ------------------------------------------------------------------
    // IPv4 address
    // ------------------------------------------------------------------

    public static String maskIp(String input) {
        if (input == null) {
            return null;
        }
        if (input.isEmpty()) {
            return "";
        }
        // An IPv4 match needs three digit-'.'-digit junctions; fewer means no match.
        if (MaskingUtils.dotQuads(MaskingUtils.prescan(input)) < 3) {
            return input;
        }
        return maskIpUnchecked(input);
    }

    /** Precondition: {@code input} is non-null, non-empty and passed the IPv4 gate. */
    static String maskIpUnchecked(String input) {
        Matcher m = MaskingPatterns.IPV4.matcher(input);
        if (!m.find()) {
            return input;
        }
        // Replacing the last octet with "xxx" can make the row longer (1.2.3.4 ->
        // 1.2.3.xxx), so the buffer gets the same headroom as the email path.
        StringBuilder sb = new StringBuilder(input.length() + GROWTH_HEADROOM);
        int last = 0;
        do {
            sb.append(input, last, m.start());
            if (isOctet(input, m.start(1), m.end(1)) && isOctet(input, m.start(2), m.end(2))
                    && isOctet(input, m.start(3), m.end(3)) && isOctet(input, m.start(4), m.end(4))) {
                // The pattern consumes the separating '.' as literals, so the text from the
                // match start up to group 4 is exactly "g1.g2.g3.".
                sb.append(input, m.start(), m.start(4));
                sb.append(MaskingPolicy.IP_LAST_OCTET_MASK);
            } else {
                // WHY keep the original: a dotted quad with an out-of-range octet is not an
                // address (version strings, decimal ids), so leave it alone rather than
                // mangle it -- CLAUDE.md asks for the conservative choice on a mismatch.
                sb.append(input, m.start(), m.end());
            }
            last = m.end();
        } while (m.find());
        sb.append(input, last, input.length());
        return sb.toString();
    }

    private static boolean isOctet(String s, int start, int end) {
        // IPV4 groups 1-4 are one to three ASCII digits, so parsing cannot fail and the
        // value cannot exceed 999 or go negative -- no try/catch and no lower-bound check.
        // Leading zeros are accepted exactly as Integer.parseInt accepted them.
        int v = 0;
        for (int i = start; i < end; i++) {
            v = v * 10 + (s.charAt(i) - '0');
        }
        return v <= 255;
    }

    // ------------------------------------------------------------------
    // Combined masking
    // ------------------------------------------------------------------

    /**
     * Applies all maskers in a fixed order. RRN and card numbers are handled first
     * because they are the longest digit runs; masking them turns their digits into
     * '*' so the shorter numeric patterns (mobile, account) cannot then misread them.
     *
     * <p>A single {@link MaskingUtils#prescan(String)} computes a necessary condition for
     * every stage, so a row with no candidate never enters the regex engine at all and is
     * returned as the same instance.
     *
     * <p><b>SAFETY -- the thresholds below are coupled to {@link MaskingPatterns} and
     * {@link MaskingPolicy}. Change a pattern without changing them and
     * {@code mask_sensitive} silently under-masks while every test still passes.</b>
     * {@code MaskingGatePropertyTest} checks the coupling mechanically.
     *
     * <p>The gates are computed from the <em>original</em> input while later stages see
     * already-masked text. That is safe because every stage is monotone in these signals:
     * <ul>
     *   <li>RRN/card/mobile/account replace digits with '*' in place -- length-preserving,
     *       so digits, digit runs, {@code 01x} triples and {@code digit '.' digit}
     *       junctions can only disappear, never appear;</li>
     *   <li>email keeps {@code min(2, local.length()) >= 1} leading local characters and the
     *       whole {@code @domain}, so the characters bordering the match are untouched, and
     *       it replaces the rest of the local part with the non-empty barrier
     *       {@link MaskingPolicy#EMAIL_MASK}, which contains no digit, '.' or '@' -- so the
     *       text it removes can never let its two neighbours become adjacent.</li>
     * </ul>
     * A gate can therefore only ever be open when it need not be, which costs a wasted
     * scan; it can never be closed when a match exists. <b>This argument breaks if
     * {@code EMAIL_MASK} becomes empty or gains a digit, '.' or '@'.</b>
     */
    public static String maskAll(String input) {
        if (input == null) {
            return null;
        }
        if (input.isEmpty()) {
            return "";
        }
        int scan = MaskingUtils.prescan(input);
        int run = MaskingUtils.looseRun(scan);
        String s = input;
        if (run >= MIN_RUN_RRN_CARD) {
            s = maskRrnUnchecked(s);        // 1. resident/foreigner registration number
            s = maskCardNoUnchecked(s);     // 2. card number
        }
        if (MaskingUtils.hasMobilePrefix(scan) && run >= MIN_RUN_MOBILE_ACCOUNT) {
            s = maskMobileUnchecked(s);     // 3. mobile phone number
        }
        if (MaskingUtils.hasAt(scan)) {
            s = maskEmailUnchecked(s);      // 4. email
        }
        if (run >= MIN_RUN_MOBILE_ACCOUNT) {
            s = maskAccountNoUnchecked(s);  // 5. account-number candidate
        }
        if (MaskingUtils.dotQuads(scan) >= 3) {
            s = maskIpUnchecked(s);         // 6. IPv4
        }
        return s;
    }
}
