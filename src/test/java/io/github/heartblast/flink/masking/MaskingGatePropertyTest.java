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

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Property test for the {@link MaskingUtils#prescan(String)} gates.
 *
 * <p>This is stronger than comparing masked output, and it is the only thing standing
 * between a future edit to {@link MaskingPatterns} and a silent masking hole: if a
 * pattern is widened but the gate thresholds are not, the gate starts rejecting rows
 * that the pattern would have matched. Output-level tests keep passing in that case,
 * because the hand-written vectors happen to open the gate. These assertions do not.
 *
 * <p>The property is one-directional by design: a closed gate must imply no match, but
 * an open gate implies nothing (the gates are necessary, not sufficient, conditions).
 */
class MaskingGatePropertyTest {

    private static final int MIN_RUN_RRN_CARD = 13;
    private static final int MIN_RUN_MOBILE_ACCOUNT = 10;

    @Test
    @DisplayName("a closed gate implies the corresponding pattern cannot match")
    void closedGateImpliesNoMatch() {
        for (String in : MaskingCorpus.full()) {
            if (in.isEmpty()) {
                continue;
            }
            int scan = MaskingUtils.prescan(in);
            int run = MaskingUtils.looseRun(scan);

            if (run < MIN_RUN_RRN_CARD) {
                assertFalse(MaskingPatterns.RRN.matcher(in).find(),
                        () -> "RRN gate closed but pattern matches: " + MaskingCorpus.escape(in));
                assertFalse(MaskingPatterns.CARD.matcher(in).find(),
                        () -> "CARD gate closed but pattern matches: " + MaskingCorpus.escape(in));
            }
            if (run < MIN_RUN_MOBILE_ACCOUNT) {
                assertFalse(MaskingPatterns.ACCOUNT.matcher(in).find(),
                        () -> "ACCOUNT gate closed but pattern matches: " + MaskingCorpus.escape(in));
                assertFalse(MaskingPatterns.MOBILE.matcher(in).find(),
                        () -> "MOBILE run gate closed but pattern matches: " + MaskingCorpus.escape(in));
            }
            if (!MaskingUtils.hasMobilePrefix(scan)) {
                assertFalse(MaskingPatterns.MOBILE.matcher(in).find(),
                        () -> "MOBILE prefix gate closed but pattern matches: " + MaskingCorpus.escape(in));
            }
            if (!MaskingUtils.hasAt(scan)) {
                assertFalse(MaskingPatterns.EMAIL.matcher(in).find(),
                        () -> "EMAIL gate closed but pattern matches: " + MaskingCorpus.escape(in));
            }
            if (MaskingUtils.dotQuads(scan) < 3) {
                assertFalse(MaskingPatterns.IPV4.matcher(in).find(),
                        () -> "IPV4 gate closed but pattern matches: " + MaskingCorpus.escape(in));
            }
        }
    }

    /**
     * {@link SensitiveMasker#maskAll(String)} computes its gates once from the original
     * input, then feeds each stage the output of the previous one. That is only sound if
     * no stage can raise a signal. This pins that monotonicity.
     */
    @Test
    @DisplayName("no masking stage can raise a pre-scan signal")
    void stagesAreMonotone() {
        List<String> corpus = MaskingCorpus.full();
        for (String in : corpus) {
            if (in.isEmpty()) {
                continue;
            }
            int before = MaskingUtils.prescan(in);
            String s = in;
            s = step("maskRrn", in, before, SensitiveMasker.maskRrn(s));
            s = step("maskCardNo", in, before, SensitiveMasker.maskCardNo(s));
            s = step("maskMobile", in, before, SensitiveMasker.maskMobile(s));
            s = step("maskEmail", in, before, SensitiveMasker.maskEmail(s));
            s = step("maskAccountNo", in, before, SensitiveMasker.maskAccountNo(s));
            step("maskIp", in, before, SensitiveMasker.maskIp(s));
        }
    }

    private static String step(String stage, String original, int before, String after) {
        int now = MaskingUtils.prescan(after);
        assertTrue(MaskingUtils.looseRun(now) <= MaskingUtils.looseRun(before),
                () -> stage + " raised looseRun for " + MaskingCorpus.escape(original));
        assertTrue(!MaskingUtils.hasAt(now) || MaskingUtils.hasAt(before),
                () -> stage + " created a '@' for " + MaskingCorpus.escape(original));
        assertTrue(!MaskingUtils.hasMobilePrefix(now) || MaskingUtils.hasMobilePrefix(before),
                () -> stage + " created a mobile prefix for " + MaskingCorpus.escape(original));
        assertTrue(MaskingUtils.dotQuads(now) <= MaskingUtils.dotQuads(before),
                () -> stage + " raised dotQuads for " + MaskingCorpus.escape(original));
        return after;
    }

    /**
     * The monotonicity argument in {@code maskAll}'s javadoc depends on EMAIL_MASK being a
     * non-empty barrier with no digit, '.' or '@'. Pin it so a policy edit cannot quietly
     * invalidate the reasoning.
     */
    @Test
    @DisplayName("EMAIL_MASK is a non-empty barrier with no digit, '.' or '@'")
    void emailMaskIsABarrier() {
        String mask = MaskingPolicy.EMAIL_MASK;
        assertFalse(mask.isEmpty(), "EMAIL_MASK must be non-empty for the maskAll gate argument");
        for (int i = 0; i < mask.length(); i++) {
            char c = mask.charAt(i);
            assertFalse(Character.isDigit(c) || c == '.' || c == '@',
                    "EMAIL_MASK must not contain a digit, '.' or '@': " + mask);
        }
        assertTrue(MaskingPolicy.EMAIL_KEEP_LOCAL >= 1,
                "EMAIL_KEEP_LOCAL must keep at least one local char for the gate argument");
    }
}
