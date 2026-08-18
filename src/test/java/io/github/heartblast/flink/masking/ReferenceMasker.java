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

import java.util.regex.Matcher;

/**
 * Core masking engine. Every UDF delegates here so the per-type rules live in a
 * single, unit-tested place and the combined {@code maskAll(String)} reuses the
 * exact same logic as the individual functions.
 *
 * <p>All methods are static and stateless (thread-safe). On {@code null} input they
 * return {@code null}; on empty input they return {@code ""}. If a match is found
 * but fails validation (e.g. an implausible RRN date), the original text for that
 * match is left unchanged rather than mangled. No method logs its input, so a raw
 * sensitive value cannot leak through this class.
 */
final class ReferenceMasker {

    private ReferenceMasker() {
    }

    private static final char MASK = MaskingPolicy.MASK_CHAR;

    // ------------------------------------------------------------------
    // Resident registration / foreigner registration number
    // ------------------------------------------------------------------

    static String maskRrn(String input) {
        if (input == null) {
            return null;
        }
        if (input.isEmpty()) {
            return "";
        }
        Matcher m = ReferencePatterns.RRN.matcher(input);
        StringBuilder sb = new StringBuilder(input.length());
        while (m.find()) {
            String token = m.group();
            // Validate the YYMMDD block to avoid masking arbitrary 13-digit numbers.
            String replacement = isPlausibleRrnDate(m.group(1))
                    ? ReferenceUtils.maskAllDigits(token, MASK)
                    : token;
            m.appendReplacement(sb, Matcher.quoteReplacement(replacement));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    private static boolean isPlausibleRrnDate(String yymmdd) {
        try {
            int month = Integer.parseInt(yymmdd.substring(2, 4));
            int day = Integer.parseInt(yymmdd.substring(4, 6));
            return month >= 1 && month <= 12 && day >= 1 && day <= 31;
        } catch (RuntimeException e) {
            // Defensive: never surface the raw value in an exception path.
            return false;
        }
    }

    // ------------------------------------------------------------------
    // Mobile phone number
    // ------------------------------------------------------------------

    static String maskMobile(String input) {
        if (input == null) {
            return null;
        }
        if (input.isEmpty()) {
            return "";
        }
        Matcher m = ReferencePatterns.MOBILE.matcher(input);
        StringBuilder sb = new StringBuilder(input.length());
        while (m.find()) {
            String prefix = m.group(1);
            String sep1 = m.group(2);
            String middle = m.group(3);
            String sep2 = m.group(4);
            String last4 = m.group(5);
            String replacement = prefix + sep1 + ReferenceUtils.repeat(MASK, middle.length()) + sep2 + last4;
            m.appendReplacement(sb, Matcher.quoteReplacement(replacement));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    // ------------------------------------------------------------------
    // Email address
    // ------------------------------------------------------------------

    static String maskEmail(String input) {
        if (input == null) {
            return null;
        }
        if (input.isEmpty()) {
            return "";
        }
        Matcher m = ReferencePatterns.EMAIL.matcher(input);
        StringBuilder sb = new StringBuilder(input.length());
        while (m.find()) {
            String email = m.group();
            int at = email.indexOf('@');
            String local = email.substring(0, at);
            String domain = email.substring(at); // includes '@'
            int keep = Math.min(MaskingPolicy.EMAIL_KEEP_LOCAL, local.length());
            String replacement = local.substring(0, keep) + MaskingPolicy.EMAIL_MASK + domain;
            m.appendReplacement(sb, Matcher.quoteReplacement(replacement));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    // ------------------------------------------------------------------
    // Card number
    // ------------------------------------------------------------------

    static String maskCardNo(String input) {
        if (input == null) {
            return null;
        }
        if (input.isEmpty()) {
            return "";
        }
        Matcher m = ReferencePatterns.CARD.matcher(input);
        StringBuilder sb = new StringBuilder(input.length());
        while (m.find()) {
            String token = m.group(1);
            String replacement = token;
            if (!MaskingPolicy.CARD_REQUIRE_LUHN || ReferenceUtils.isLuhnValid(token)) {
                replacement = ReferenceUtils.maskDigits(
                        token, MaskingPolicy.CARD_KEEP_START, MaskingPolicy.CARD_KEEP_END, MASK);
            }
            m.appendReplacement(sb, Matcher.quoteReplacement(replacement));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    // ------------------------------------------------------------------
    // Account number candidate
    // ------------------------------------------------------------------

    static String maskAccountNo(String input) {
        if (input == null) {
            return null;
        }
        if (input.isEmpty()) {
            return "";
        }
        Matcher m = ReferencePatterns.ACCOUNT.matcher(input);
        StringBuilder sb = new StringBuilder(input.length());
        while (m.find()) {
            String token = m.group(1);
            String replacement = ReferenceUtils.maskDigits(
                    token, MaskingPolicy.ACCOUNT_KEEP_START, MaskingPolicy.ACCOUNT_KEEP_END, MASK);
            m.appendReplacement(sb, Matcher.quoteReplacement(replacement));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    // ------------------------------------------------------------------
    // IPv4 address
    // ------------------------------------------------------------------

    static String maskIp(String input) {
        if (input == null) {
            return null;
        }
        if (input.isEmpty()) {
            return "";
        }
        Matcher m = ReferencePatterns.IPV4.matcher(input);
        StringBuilder sb = new StringBuilder(input.length());
        while (m.find()) {
            String replacement = m.group();
            if (isOctet(m.group(1)) && isOctet(m.group(2))
                    && isOctet(m.group(3)) && isOctet(m.group(4))) {
                replacement = m.group(1) + "." + m.group(2) + "." + m.group(3)
                        + "." + MaskingPolicy.IP_LAST_OCTET_MASK;
            }
            m.appendReplacement(sb, Matcher.quoteReplacement(replacement));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    private static boolean isOctet(String s) {
        try {
            int v = Integer.parseInt(s);
            return v >= 0 && v <= 255;
        } catch (RuntimeException e) {
            return false;
        }
    }

    // ------------------------------------------------------------------
    // Combined masking
    // ------------------------------------------------------------------

    /**
     * Applies all maskers in a fixed order. RRN and card numbers are handled first
     * because they are the longest digit runs; masking them turns their digits into
     * '*' so the shorter numeric patterns (mobile, account) cannot then misread them.
     */
    static String maskAll(String input) {
        if (input == null) {
            return null;
        }
        if (input.isEmpty()) {
            return "";
        }
        String s = input;
        s = maskRrn(s);        // 1. resident/foreigner registration number
        s = maskCardNo(s);     // 2. card number
        s = maskMobile(s);     // 3. mobile phone number
        s = maskEmail(s);      // 4. email
        s = maskAccountNo(s);  // 5. account-number candidate
        s = maskIp(s);         // 6. IPv4
        return s;
    }
}
