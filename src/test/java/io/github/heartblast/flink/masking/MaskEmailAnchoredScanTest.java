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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Dedicated differential test for the '@'-anchored email scan, which replaced
 * {@code Matcher.find()} in {@link SensitiveMasker#maskEmail(String)}.
 *
 * <p>The general corpus is too sparse in '@' to exercise the interesting cases -- matches
 * that abut, a '@' whose candidate fails on the domain half, a match resuming inside a
 * long local-part run. This one runs a '@'-dense alphabet and an exhaustive sweep of
 * small '@' placements against the frozen {@code find()}-based implementation.
 */
class MaskEmailAnchoredScanTest {

    private static void assertSameAsReference(String in) {
        assertEquals(ReferenceMasker.maskEmail(in), SensitiveMasker.maskEmail(in),
                () -> "anchored email scan diverged for " + MaskingCorpus.escape(in));
    }

    @Test
    @DisplayName("matches the frozen find()-based scan over a '@'-dense alphabet")
    void densealphabet() {
        Random rnd = new Random(MaskingCorpus.SEED);
        for (String in : MaskingCorpus.emailDense(rnd, Math.max(50_000, MaskingCorpus.fuzzIterations()))) {
            assertSameAsReference(in);
        }
    }

    @Test
    @DisplayName("matches the frozen scan for every placement of one, two and three '@'")
    void exhaustiveAtPlacements() {
        // A short base of local-part-legal characters, into which '@' is written at every
        // combination of positions. This is what catches an off-by-one in the resume rule.
        char[] base = "ab.c-d0e".toCharArray();
        int n = base.length;
        List<String> cases = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            char[] c1 = base.clone();
            c1[i] = '@';
            cases.add(new String(c1));
            for (int j = i + 1; j < n; j++) {
                char[] c2 = base.clone();
                c2[i] = '@';
                c2[j] = '@';
                cases.add(new String(c2));
                for (int k = j + 1; k < n; k++) {
                    char[] c3 = base.clone();
                    c3[i] = '@';
                    c3[j] = '@';
                    c3[k] = '@';
                    cases.add(new String(c3));
                }
            }
        }
        for (String c : cases) {
            assertSameAsReference(c);
            // The same shapes with a real domain suffix, so some candidates actually match.
            assertSameAsReference(c + ".com");
            assertSameAsReference("x" + c + "@example.com y");
        }
    }

    @Test
    @DisplayName("matches the frozen scan on hand-picked shapes around the resume rule")
    void handPicked() {
        String[] cases = {
            "", "@", "@@", "@@@", "a@", "@a", "a@b", "a@b.c", "a@b.co", "a@b.c1",
            "-@-.-", "....@....com", "aa@bb.cc11@dd.ee", "a@b.co@c.de",
            "hong@example.comhong@example.com",
            "hong@example.com@example.com",
            "com.example.Bar@1b6d3586",
            "{\"@timestamp\":\"2026-08-18T10:22:41.123Z\",\"user\":\"hong@example.com\"}",
            "a@b.co d@e.fg h@i.jk",
            "user@localhost",
            "@example.com",
            "a".repeat(300) + "@example.com",
            "a".repeat(300) + "@" + "b".repeat(300),
            "x@" + "y".repeat(200) + ".com",
        };
        for (String c : cases) {
            assertSameAsReference(c);
        }
    }

    /**
     * The scan exists because {@code find()} was quadratic in the length of a local-part
     * character run. Pin the fix with a wide, '@'-bearing row that the old code could not
     * process quickly: an ECS-style document always carries "@timestamp", so the plain
     * {@code indexOf('@')} guard does not help here.
     */
    @Test
    @DisplayName("a wide JWT-bearing ECS row is processed without the quadratic stall")
    void wideRowDoesNotStall() {
        String jwt = "eyJhbGciOiJIUzI1NiJ9." + "AbCdEf0123456789".repeat(120) + ".c2lnbmF0dXJl";
        String row = "{\"@timestamp\":\"2026-08-18T10:22:41.123Z\",\"authorization\":\"Bearer "
                + jwt + "\",\"user\":\"hong@example.com\"}";
        assertSameAsReference(row);
        assertTimeoutPreemptively(Duration.ofSeconds(5), () -> {
            String out = null;
            for (int i = 0; i < 20_000; i++) {
                out = SensitiveMasker.maskEmail(row);
            }
            assertEquals(ReferenceMasker.maskEmail(row), out);
        }, "20k wide rows should be far inside 5s once the scan is anchored on '@'");
    }
}
