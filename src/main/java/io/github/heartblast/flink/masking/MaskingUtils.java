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
 * Stateless, thread-safe string helpers shared by the masking logic.
 *
 * <p>None of these methods log, so a sensitive value can never leak through this
 * class even on malformed input.
 */
public final class MaskingUtils {

    private MaskingUtils() {
    }

    // ------------------------------------------------------------------
    // Pre-scan: cheap necessary conditions for the masking patterns
    // ------------------------------------------------------------------

    /** Bit 5 of a {@link #prescan(String)} result: the input contains '@'. */
    private static final int AT_BIT = 1 << 5;

    /** Bit 6 of a {@link #prescan(String)} result: the input contains a literal 01[016789]. */
    private static final int MOBILE_PREFIX_BIT = 1 << 6;

    /** Bits 7-8 of a {@link #prescan(String)} result: digit '.' digit triples, capped at 3. */
    private static final int DOT_QUAD_SHIFT = 7;

    /** Bits 0-4 of a {@link #prescan(String)} result: longest separated digit run, capped at 31. */
    private static final int LOOSE_RUN_MASK = 0x1F;

    /**
     * Single O(n) pass computing cheap <b>necessary</b> conditions for every pattern in
     * {@link MaskingPatterns}, packed into one {@code int} so nothing is allocated.
     *
     * <p>Decode with {@link #looseRun(int)}, {@link #hasAt(int)},
     * {@link #hasMobilePrefix(int)} and {@link #dotQuads(int)}.
     *
     * <p><b>SAFETY -- this method is coupled to {@link MaskingPatterns}. If a pattern
     * changes, the signals and the thresholds in {@code SensitiveMasker} must change with
     * it, otherwise masking silently stops firing and every existing test still passes.</b>
     * {@code MaskingGatePropertyTest} checks the coupling mechanically.
     *
     * <p>The signals are:
     * <ul>
     *   <li><b>looseRun</b> -- the longest run of digits joined by at most one {@code '-'}
     *       or {@code ' '} separator between adjacent digits. Every RRN (6+7), CARD (13-19),
     *       ACCOUNT (10-14) and MOBILE (3+3..4+4) match is by construction a substring of
     *       such a run, so the run length is an upper bound on any match's digit count.</li>
     *   <li><b>hasAt</b> -- EMAIL contains a mandatory literal {@code '@'} outside any
     *       optional group or alternation.</li>
     *   <li><b>hasMobilePrefix</b> -- MOBILE group 1 is the contiguous literal class
     *       {@code 01[016789]}.</li>
     *   <li><b>dotQuads</b> -- IPV4 contains three {@code digit '.' digit} junctions.</li>
     * </ul>
     */
    public static int prescan(String s) {
        final int n = s.length();
        int run = 0;
        int maxRun = 0;
        int dotQuads = 0;
        int flags = 0;
        for (int i = 0; i < n; i++) {
            char c = s.charAt(i);
            if (isAsciiDigit(c)) {
                if (++run > maxRun) {
                    maxRun = run;
                }
                if (c == '0' && i + 2 < n && s.charAt(i + 1) == '1' && isMobileThird(s.charAt(i + 2))) {
                    flags |= MOBILE_PREFIX_BIT;
                }
            } else if ((c == '-' || c == ' ') && run > 0 && i + 1 < n && isAsciiDigit(s.charAt(i + 1))) {
                // A single separator between two digits keeps the loose token going.
                continue;
            } else {
                if (c == '@') {
                    flags |= AT_BIT;
                } else if (c == '.' && run > 0 && i + 1 < n && isAsciiDigit(s.charAt(i + 1))) {
                    dotQuads++;
                }
                run = 0;
            }
        }
        if (maxRun > LOOSE_RUN_MASK) {
            // Callers only compare against 10 and 13, so saturating at 31 loses nothing.
            maxRun = LOOSE_RUN_MASK;
        }
        if (dotQuads > 3) {
            dotQuads = 3;
        }
        return maxRun | flags | (dotQuads << DOT_QUAD_SHIFT);
    }

    /** Longest separated digit run seen by {@link #prescan(String)}, saturated at 31. */
    public static int looseRun(int prescan) {
        return prescan & LOOSE_RUN_MASK;
    }

    /** Whether {@link #prescan(String)} saw a '@'. */
    public static boolean hasAt(int prescan) {
        return (prescan & AT_BIT) != 0;
    }

    /** Whether {@link #prescan(String)} saw a literal {@code 01[016789]}. */
    public static boolean hasMobilePrefix(int prescan) {
        return (prescan & MOBILE_PREFIX_BIT) != 0;
    }

    /** Number of {@code digit '.' digit} junctions seen by {@link #prescan(String)}, capped at 3. */
    public static int dotQuads(int prescan) {
        return prescan >>> DOT_QUAD_SHIFT;
    }

    private static boolean isMobileThird(char c) {
        return c == '0' || c == '1' || c == '6' || c == '7' || c == '8' || c == '9';
    }

    /**
     * The EMAIL local-part class {@code [A-Za-z0-9._%+-]} expressed as a branch, so the
     * email scan can walk left from a '@' without running the regex engine.
     *
     * <p><b>Must stay in step with {@link MaskingPatterns#EMAIL}.</b> Note in particular
     * that it does not contain '@', which is what lets the scan treat each '@' as the
     * separator of at most one candidate address.
     */
    public static boolean isEmailLocalChar(char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
                || c == '.' || c == '_' || c == '%' || c == '+' || c == '-';
    }

    /**
     * Masks digits of {@code token} while preserving every non-digit character
     * (separators such as '-' and ' ' stay in place).
     *
     * @param keepStart number of leading digits to keep in clear text
     * @param keepEnd   number of trailing digits to keep in clear text
     */
    public static String maskDigits(String token, int keepStart, int keepEnd, char maskChar) {
        StringBuilder sb = new StringBuilder(token.length());
        appendMaskedDigits(sb, token, 0, token.length(), keepStart, keepEnd, maskChar);
        return sb.toString();
    }

    /**
     * Same rule as {@link #maskDigits}, written straight into {@code sb} over the region
     * {@code [start, end)} of {@code s}. The maskers use this so a match's replacement never
     * has to be materialised as a String only to be copied into the output buffer and
     * dropped.
     *
     * <p>Where {@code maskDigits} counted the token's digits up front and then compared
     * {@code digitIndex >= totalDigits - keepEnd}, this walks back from {@code end} to find
     * the character index at which the last {@code keepEnd} digits begin. The two are
     * equivalent: if the region holds at least {@code keepEnd} digits the backward walk lands
     * exactly on the {@code keepEnd}-th digit from the end, and if it holds fewer the walk
     * stops at {@code start} and every digit is kept -- which is what the original comparison
     * did once {@code totalDigits - keepEnd} went negative.
     */
    static void appendMaskedDigits(StringBuilder sb, String s, int start, int end,
                                   int keepStart, int keepEnd, char maskChar) {
        int tailCut = end;                      // digits at index >= tailCut are kept
        if (keepEnd > 0) {
            int seen = 0;
            int i = end;
            while (i > start && seen < keepEnd) {
                if (isAsciiDigit(s.charAt(i - 1))) {
                    seen++;
                }
                i--;
            }
            tailCut = i;
        }
        int digitIndex = 0;
        for (int i = start; i < end; i++) {
            char c = s.charAt(i);
            if (isAsciiDigit(c)) {
                sb.append((digitIndex < keepStart || i >= tailCut) ? c : maskChar);
                digitIndex++;
            } else {
                sb.append(c);
            }
        }
    }

    /** Masks every digit, preserving non-digit characters (used for full RRN masking). */
    public static String maskAllDigits(String token, char maskChar) {
        return maskDigits(token, 0, 0, maskChar);
    }

    /** Repeats {@code maskChar} {@code count} times. */
    public static String repeat(char maskChar, int count) {
        return String.valueOf(maskChar).repeat(Math.max(0, count));
    }

    /** Counts ASCII digits in {@code s}. */
    public static int countDigits(String s) {
        int n = 0;
        for (int i = 0; i < s.length(); i++) {
            if (isAsciiDigit(s.charAt(i))) {
                n++;
            }
        }
        return n;
    }

    /**
     * Returns {@code true} if the digits contained in {@code token} satisfy the Luhn
     * checksum. Non-digit characters are ignored. Optional, off by default for card
     * masking (see {@link MaskingPolicy#CARD_REQUIRE_LUHN}).
     */
    public static boolean isLuhnValid(String token) {
        return isLuhnValid(token, 0, token.length());
    }

    /** {@link #isLuhnValid(String)} over the region {@code [start, end)}, without a substring. */
    static boolean isLuhnValid(String token, int start, int end) {
        int sum = 0;
        boolean doubleDigit = false;
        int digits = 0;
        for (int i = end - 1; i >= start; i--) {
            char c = token.charAt(i);
            if (!isAsciiDigit(c)) {
                continue;
            }
            int d = c - '0';
            if (doubleDigit) {
                d *= 2;
                if (d > 9) {
                    d -= 9;
                }
            }
            sum += d;
            doubleDigit = !doubleDigit;
            digits++;
        }
        return digits > 0 && sum % 10 == 0;
    }

    private static boolean isAsciiDigit(char c) {
        return c >= '0' && c <= '9';
    }
}
