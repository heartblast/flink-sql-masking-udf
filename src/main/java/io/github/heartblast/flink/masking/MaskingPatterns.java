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

import java.util.regex.Pattern;

/**
 * Pre-compiled regular expressions for each sensitive-data type.
 *
 * <p>All patterns are compiled once as {@code static final} (per-call compilation
 * would be a hot-path allocation in a streaming job) and are free of nested,
 * unbounded quantifiers to avoid catastrophic backtracking. Numeric patterns keep a
 * "previous character is not a digit" boundary so they do not fire inside a longer
 * digit run, which reduces false positives.
 *
 * <p><b>Why the numeric patterns consume their first character before asserting.</b>
 * The obvious spelling is a leading {@code (?<![0-9])}. That makes the compiled root a
 * lookbehind node, so {@code find()} pays a save/restore of the lookbehind bound plus a
 * nested match at <em>every</em> offset of the row before it ever looks at the character
 * in front of it. Consuming the first character first and then asserting over a
 * two-character window expresses the same constraint -- the just-consumed character pins
 * the second window character, so {@code (?<![0-9][0-9])} after one digit reduces to
 * "the character before it is not a digit" -- while letting a plain character-class
 * comparison reject non-matching offsets. At offset 0 a two-character lookbehind cannot
 * be satisfied and therefore passes, which is what the one-character form does there too.
 * Group numbers and group spans are unchanged; {@code PatternSpanEquivalenceTest} proves
 * this mechanically against the frozen originals.
 *
 * <p><b>Any edit here must be re-checked against {@link MaskingUtils#prescan(String)}</b>,
 * whose gates encode a necessary condition for each of these patterns.
 */
public final class MaskingPatterns {

    private MaskingPatterns() {
    }

    /**
     * Resident registration / foreigner registration number: 6 digits, optional
     * '-' or space, then 7 digits. Group 1 is the leading YYMMDD block, which is
     * date-validated in code to cut false positives.
     */
    public static final Pattern RRN =
            Pattern.compile("(\\d(?<![0-9][0-9])\\d{5})([- ]?)(\\d{7})(?![0-9])");

    /**
     * Korean mobile number: 01[0/1/6/7/8/9] prefix, 3-4 middle digits, 4 trailing
     * digits, with optional '-' or space separators.
     * Groups: 1=prefix, 2=sep, 3=middle, 4=sep, 5=last4.
     */
    public static final Pattern MOBILE =
            Pattern.compile("(0(?<![0-9]0)1[016789])([- ]?)(\\d{3,4})([- ]?)(\\d{4})(?![0-9])");

    /**
     * Deliberately simple, linear-time email matcher. Not RFC-5322 complete; it is
     * tuned for log/JSON/query-string scraping, not address validation.
     */
    public static final Pattern EMAIL =
            Pattern.compile("[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}");

    /**
     * Card-number candidate: 13-19 digits optionally grouped by single '-'/space
     * separators. No trailing separator is captured.
     */
    public static final Pattern CARD =
            Pattern.compile("(\\d(?<![0-9][0-9])(?:[ -]?\\d){12,18})(?![0-9])");

    /**
     * Account-number candidate: 10-14 digits optionally grouped by '-'/space.
     * Account formats vary widely by bank, so this is a heuristic with a known
     * false-positive rate (see README).
     */
    public static final Pattern ACCOUNT =
            Pattern.compile("(\\d(?<![0-9][0-9])(?:[ -]?\\d){9,13})(?![0-9])");

    /**
     * IPv4 dotted-quad. Octet range (0-255) is validated in code; IPv6 is out of
     * scope for this version (see README / TODO).
     */
    public static final Pattern IPV4 =
            Pattern.compile("(\\d(?<![0-9.][0-9])\\d{0,2})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})(?![0-9.])");
}
