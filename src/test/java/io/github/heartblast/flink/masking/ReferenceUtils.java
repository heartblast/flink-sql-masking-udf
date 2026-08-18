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

/**
 * Stateless, thread-safe string helpers shared by the masking logic.
 *
 * <p>None of these methods log, so a sensitive value can never leak through this
 * class even on malformed input.
 */
final class ReferenceUtils {

    private ReferenceUtils() {
    }

    /**
     * Masks digits of {@code token} while preserving every non-digit character
     * (separators such as '-' and ' ' stay in place).
     *
     * @param keepStart number of leading digits to keep in clear text
     * @param keepEnd   number of trailing digits to keep in clear text
     */
    static String maskDigits(String token, int keepStart, int keepEnd, char maskChar) {
        int totalDigits = countDigits(token);
        StringBuilder sb = new StringBuilder(token.length());
        int digitIndex = 0;
        for (int i = 0; i < token.length(); i++) {
            char c = token.charAt(i);
            if (isAsciiDigit(c)) {
                boolean keep = digitIndex < keepStart || digitIndex >= totalDigits - keepEnd;
                sb.append(keep ? c : maskChar);
                digitIndex++;
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    /** Masks every digit, preserving non-digit characters (used for full RRN masking). */
    static String maskAllDigits(String token, char maskChar) {
        return maskDigits(token, 0, 0, maskChar);
    }

    /** Repeats {@code maskChar} {@code count} times. */
    static String repeat(char maskChar, int count) {
        return String.valueOf(maskChar).repeat(Math.max(0, count));
    }

    /** Counts ASCII digits in {@code s}. */
    static int countDigits(String s) {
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
     * masking (see {@code MaskingPolicy.CARD_REQUIRE_LUHN}).
     */
    static boolean isLuhnValid(String token) {
        int sum = 0;
        boolean doubleDigit = false;
        int digits = 0;
        for (int i = token.length() - 1; i >= 0; i--) {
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
