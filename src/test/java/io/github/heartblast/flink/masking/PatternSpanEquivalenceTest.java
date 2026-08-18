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

import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Proves that the rewritten patterns in {@link MaskingPatterns} recognise exactly the same
 * language, at exactly the same offsets, with exactly the same group spans, as the frozen
 * {@link ReferencePatterns}.
 *
 * <p>Comparing masked output is not enough here. The maskers reassemble their replacement
 * from group spans, so a pattern edit that shifted a group boundary while leaving the whole
 * match intact would keep the current output tests green and only misbehave on inputs they
 * do not cover. This test compares {@code start()}, {@code end()} and every
 * {@code start(g)}/{@code end(g)} for every match of every corpus input.
 */
class PatternSpanEquivalenceTest {

    private static void assertSameSpans(String name, Pattern reference, Pattern actual) {
        assertEquals(reference.matcher("").groupCount(), actual.matcher("").groupCount(),
                name + ": group count changed");
        for (String in : MaskingCorpus.full()) {
            Matcher r = reference.matcher(in);
            Matcher a = actual.matcher(in);
            int match = 0;
            while (true) {
                boolean rf = r.find();
                boolean af = a.find();
                final int idx = match;
                assertEquals(rf, af,
                        () -> name + " find() #" + idx + " diverged for " + MaskingCorpus.escape(in));
                if (!rf) {
                    break;
                }
                assertEquals(r.start(), a.start(),
                        () -> name + " start() #" + idx + " diverged for " + MaskingCorpus.escape(in));
                assertEquals(r.end(), a.end(),
                        () -> name + " end() #" + idx + " diverged for " + MaskingCorpus.escape(in));
                for (int g = 1; g <= r.groupCount(); g++) {
                    final int gg = g;
                    assertEquals(r.start(g), a.start(g),
                            () -> name + " start(" + gg + ") #" + idx + " diverged for "
                                    + MaskingCorpus.escape(in));
                    assertEquals(r.end(g), a.end(g),
                            () -> name + " end(" + gg + ") #" + idx + " diverged for "
                                    + MaskingCorpus.escape(in));
                }
                match++;
            }
        }
    }

    @Test
    @DisplayName("RRN spans are identical to the frozen pattern")
    void rrn() {
        assertSameSpans("RRN", ReferencePatterns.RRN, MaskingPatterns.RRN);
    }

    @Test
    @DisplayName("MOBILE spans are identical to the frozen pattern")
    void mobile() {
        assertSameSpans("MOBILE", ReferencePatterns.MOBILE, MaskingPatterns.MOBILE);
    }

    @Test
    @DisplayName("CARD spans are identical to the frozen pattern")
    void card() {
        assertSameSpans("CARD", ReferencePatterns.CARD, MaskingPatterns.CARD);
    }

    @Test
    @DisplayName("ACCOUNT spans are identical to the frozen pattern")
    void account() {
        assertSameSpans("ACCOUNT", ReferencePatterns.ACCOUNT, MaskingPatterns.ACCOUNT);
    }

    @Test
    @DisplayName("IPV4 spans are identical to the frozen pattern")
    void ipv4() {
        assertSameSpans("IPV4", ReferencePatterns.IPV4, MaskingPatterns.IPV4);
    }

    @Test
    @DisplayName("EMAIL spans are identical to the frozen pattern")
    void email() {
        assertSameSpans("EMAIL", ReferencePatterns.EMAIL, MaskingPatterns.EMAIL);
    }
}
