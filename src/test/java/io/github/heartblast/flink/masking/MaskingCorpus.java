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

import java.util.ArrayList;
import java.util.List;
import java.util.Random;

/**
 * Shared input corpus for the differential / property tests that guard the CPU
 * refactor. Every value here is dummy data (see CLAUDE.md testing rules).
 *
 * <p>The corpus is built in four layers:
 * <ol>
 *   <li>every input literal asserted by the eight UDF test classes,</li>
 *   <li>hand-picked edges (match at index 0, match at end of input, adjacent
 *       matches, replacement-metacharacter neighbours, degenerate shapes),</li>
 *   <li>random strings over an alphabet that can spell every pattern,</li>
 *   <li>structural combinations: seed + junk + seed.</li>
 * </ol>
 *
 * <p>The fuzz size defaults to 50_000 so CI stays fast; raise it with
 * {@code -Dmasking.fuzz.iterations=1000000} for a deep local run. The seed is
 * fixed so any failure is reproducible.
 */
final class MaskingCorpus {

    private MaskingCorpus() {
    }

    static final long SEED = 20260818L;

    /** Alphabet rich enough to spell RRN, card, account, mobile, email, IPv4 and JSON noise. */
    private static final String ALPHABET = "0123456789- .@abcXYz_%+:/=,\"{}?&\t\n가나";

    /** Alphabet biased towards '@' and email-local characters (used by the EMAIL scan test). */
    static final String EMAIL_ALPHABET = "@.abzAZ09_%+-";

    static int fuzzIterations() {
        return Integer.getInteger("masking.fuzz.iterations", 50_000);
    }

    /** Inputs asserted by the existing UDF tests -- the behaviour that must not move. */
    static List<String> seeds() {
        List<String> s = new ArrayList<>();
        s.add("900101-1234567");
        s.add("900101 1234567");
        s.add("9001011234567");
        s.add("991301-1234567");
        s.add("고객 주민번호는 900101-1234567 입니다.");
        s.add("010-1234-5678");
        s.add("01012345678");
        s.add("010 1234 5678");
        s.add("011-123-4567");
        s.add("전화번호는 010-1234-5678 입니다.");
        s.add("phone=01012345678&x=1");
        s.add("hong@example.com");
        s.add("a@example.com");
        s.add("hong.gildong@test.co.kr");
        s.add("email=hong@example.com");
        s.add("?email=hong@example.com&x=1");
        s.add("1234-5678-9012-3456");
        s.add("1234 5678 9012 3456");
        s.add("1234567890123456");
        s.add("card=1234-5678-9012-3456");
        s.add("1234567890123");
        s.add("123456789");
        s.add("12345678901234567890");
        s.add("123-456789-01-234");
        s.add("acct=1234567890123");
        s.add("192.168.10.123");
        s.add("src=192.168.10.123");
        s.add("999.999.999.999");
        s.add("user hong@example.com called 010-1234-5678");
        s.add("{\"rrn\":\"900101-1234567\",\"card\":\"1234-5678-9012-3456\","
                + "\"mobile\":\"010-1234-5678\",\"email\":\"hong@example.com\","
                + "\"ip\":\"192.168.10.123\"}");
        s.add("uri=/login?rrn=900101-1234567&card=1234-5678-9012-3456&ip=192.168.10.123");
        s.add("just a normal log line");
        s.add("no sensitive data here");
        s.add("call the office");
        s.add("no ip here");
        s.add("no card here");
        s.add("no account here");
        s.add("no address here");
        s.add("dummy-user-id");
        s.add("1234");
        s.add("");
        return s;
    }

    /** Edge cases the random layer is unlikely to hit. */
    static List<String> edges() {
        List<String> s = new ArrayList<>();
        // degenerate '@' shapes
        s.add("@");
        s.add("@@");
        s.add("a@");
        s.add("@a");
        s.add("a@b.c1");
        s.add("-@-.-");
        s.add("....@....com");
        s.add("com.example.Bar@1b6d3586");
        s.add("aa@bb.cc11@dd.ee");
        s.add("{\"@timestamp\":\"2026-08-18T10:22:41.123Z\"}");
        s.add("a@b.co");
        // dotted-quad shapes
        s.add("1.2.3.4");
        s.add("1.2.3.4.5");
        s.add("01.02.03.004");
        s.add("0.0.0.0");
        s.add("255.255.255.255");
        s.add("256.1.1.1");
        s.add("192.168.10.1");
        // digit-run shapes, incl. the CARD match that starts mid-token after a hyphen
        s.add("12345678901234567890123-4567890123456");
        s.add("1234567890123456789");
        s.add("12345678901");
        s.add("123456789012345678901234567890");
        // replacement metacharacters next to real matches
        s.add("$1 900101-1234567 $1");
        s.add("\\2 010-1234-5678 \\2");
        s.add("${x}hong@example.com${y}");
        s.add("cost is $100 for 1234-5678-9012-3456");
        // match at index 0 / at end of input / adjacent matches
        s.add("900101-1234567 tail");
        s.add("head 900101-1234567");
        s.add("900101-1234567900101-1234567");
        s.add("hong@example.comhong@example.com");
        s.add("192.168.10.123 192.168.10.124");
        // separators and degenerate lengths
        s.add(" ");
        s.add("-");
        s.add(".");
        s.add("0");
        s.add("01");
        s.add("0101234567");
        // realistic log lines
        s.add("2026-08-18 11:42:07.913 INFO  c.e.Svc - ok");
        s.add("ts=1755512527913 level=info msg=done");
        s.add("{\"@timestamp\":\"2026-08-18T10:22:41.123Z\",\"trace.id\":\"4bf92f3577b34da6\","
                + "\"client.ip\":\"192.168.10.123\",\"user\":\"hong@example.com\"}");
        // long prefix then PII (exercises buffer growth and the quadratic EMAIL path)
        s.add("x".repeat(2000) + " 900101-1234567");
        s.add("a".repeat(700) + "@example.com");
        s.add("A1b2C3d4".repeat(90) + " end");
        return s;
    }

    /** Random strings over {@link #ALPHABET}, lengths 0..400. */
    static List<String> random(Random rnd, int count) {
        List<String> s = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            int len = rnd.nextInt(401);
            StringBuilder sb = new StringBuilder(len);
            for (int j = 0; j < len; j++) {
                sb.append(ALPHABET.charAt(rnd.nextInt(ALPHABET.length())));
            }
            s.add(sb.toString());
        }
        return s;
    }

    /** seed + junk + seed, so real matches sit next to arbitrary text. */
    static List<String> structural(Random rnd, int count) {
        List<String> seeds = seeds();
        List<String> s = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            StringBuilder sb = new StringBuilder();
            int parts = 2 + rnd.nextInt(3);
            for (int p = 0; p < parts; p++) {
                sb.append(seeds.get(rnd.nextInt(seeds.size())));
                int junk = rnd.nextInt(8);
                for (int j = 0; j < junk; j++) {
                    sb.append(ALPHABET.charAt(rnd.nextInt(ALPHABET.length())));
                }
            }
            s.add(sb.toString());
        }
        return s;
    }

    /** Random strings over a '@'-dense alphabet, lengths 0..120. */
    static List<String> emailDense(Random rnd, int count) {
        List<String> s = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            int len = rnd.nextInt(121);
            StringBuilder sb = new StringBuilder(len);
            for (int j = 0; j < len; j++) {
                sb.append(EMAIL_ALPHABET.charAt(rnd.nextInt(EMAIL_ALPHABET.length())));
            }
            s.add(sb.toString());
        }
        return s;
    }

    /** The full corpus: seeds + edges + random + structural, sized by {@link #fuzzIterations()}. */
    static List<String> full() {
        Random rnd = new Random(SEED);
        int n = fuzzIterations();
        List<String> s = new ArrayList<>(n + 128);
        s.addAll(seeds());
        s.addAll(edges());
        s.addAll(random(rnd, n / 2));
        s.addAll(structural(rnd, n / 2));
        return s;
    }

    /** Renders an input so a failure message stays readable (dummy data only). */
    static String escape(String in) {
        if (in == null) {
            return "null";
        }
        StringBuilder sb = new StringBuilder(in.length() + 8).append('"');
        for (int i = 0; i < in.length(); i++) {
            char c = in.charAt(i);
            switch (c) {
                case '\n' -> sb.append("\\n");
                case '\t' -> sb.append("\\t");
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                default -> sb.append(c);
            }
        }
        return sb.append('"').toString();
    }
}
