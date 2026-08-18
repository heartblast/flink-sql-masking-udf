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

// FROZEN at 99af42c. Do not modify. This is the behavioural oracle for the CPU refactor.

import java.util.regex.Pattern;

/**
 * Pre-compiled regular expressions for each sensitive-data type.
 *
 * <p>All patterns are compiled once as {@code static final} (per-call compilation
 * would be a hot-path allocation in a streaming job) and are free of nested,
 * unbounded quantifiers to avoid catastrophic backtracking. Numeric patterns use
 * {@code (?<![0-9])}/{@code (?![0-9])} boundaries so they do not fire inside a
 * longer digit run, which reduces false positives.
 */
final class ReferencePatterns {

    private ReferencePatterns() {
    }

    /**
     * Resident registration / foreigner registration number: 6 digits, optional
     * '-' or space, then 7 digits. Group 1 is the leading YYMMDD block, which is
     * date-validated in code to cut false positives.
     */
    static final Pattern RRN =
            Pattern.compile("(?<![0-9])(\\d{6})([- ]?)(\\d{7})(?![0-9])");

    /**
     * Korean mobile number: 01[0/1/6/7/8/9] prefix, 3-4 middle digits, 4 trailing
     * digits, with optional '-' or space separators.
     * Groups: 1=prefix, 2=sep, 3=middle, 4=sep, 5=last4.
     */
    static final Pattern MOBILE =
            Pattern.compile("(?<![0-9])(01[016789])([- ]?)(\\d{3,4})([- ]?)(\\d{4})(?![0-9])");

    /**
     * Deliberately simple, linear-time email matcher. Not RFC-5322 complete; it is
     * tuned for log/JSON/query-string scraping, not address validation.
     */
    static final Pattern EMAIL =
            Pattern.compile("[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}");

    /**
     * Card-number candidate: 13-19 digits optionally grouped by single '-'/space
     * separators. No trailing separator is captured.
     */
    static final Pattern CARD =
            Pattern.compile("(?<![0-9])(\\d(?:[ -]?\\d){12,18})(?![0-9])");

    /**
     * Account-number candidate: 10-14 digits optionally grouped by '-'/space.
     * Account formats vary widely by bank, so this is a heuristic with a known
     * false-positive rate (see README).
     */
    static final Pattern ACCOUNT =
            Pattern.compile("(?<![0-9])(\\d(?:[ -]?\\d){9,13})(?![0-9])");

    /**
     * IPv4 dotted-quad. Octet range (0-255) is validated in code; IPv6 is out of
     * scope for this version (see README / TODO).
     */
    static final Pattern IPV4 =
            Pattern.compile("(?<![0-9.])(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})(?![0-9.])");
}
