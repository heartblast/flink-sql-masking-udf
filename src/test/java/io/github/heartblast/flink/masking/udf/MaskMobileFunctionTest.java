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
package io.github.heartblast.flink.masking.udf;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** All test data are dummy values only. */
class MaskMobileFunctionTest {

    private final MaskMobileFunction fn = new MaskMobileFunction();

    @Test
    @DisplayName("masks hyphenated mobile (3-4-4)")
    void hyphenated() {
        assertEquals("010-****-5678", fn.eval("010-1234-5678"));
    }

    @Test
    @DisplayName("masks contiguous mobile")
    void contiguous() {
        assertEquals("010****5678", fn.eval("01012345678"));
    }

    @Test
    @DisplayName("masks space-separated mobile")
    void spaced() {
        assertEquals("010 **** 5678", fn.eval("010 1234 5678"));
    }

    @Test
    @DisplayName("masks 3-3-4 mobile")
    void threeThreeFour() {
        assertEquals("011-***-4567", fn.eval("011-123-4567"));
    }

    @Test
    @DisplayName("masks mobile embedded in a sentence")
    void embedded() {
        assertEquals("전화번호는 010-****-5678 입니다.", fn.eval("전화번호는 010-1234-5678 입니다."));
    }

    @Test
    @DisplayName("masks mobile inside a URL query string")
    void queryString() {
        assertEquals("phone=010****5678&x=1", fn.eval("phone=01012345678&x=1"));
    }

    @Test
    @DisplayName("keeps text without a mobile number")
    void noPattern() {
        assertEquals("call the office", fn.eval("call the office"));
    }

    @Test
    @DisplayName("does not mask a non-mobile digit run (false-positive guard)")
    void falsePositive() {
        assertEquals("1234567890123", fn.eval("1234567890123"));
    }

    @Test
    @DisplayName("null in -> null out")
    void nullInput() {
        assertNull(fn.eval(null));
    }

    @Test
    @DisplayName("empty in -> empty out")
    void emptyInput() {
        assertEquals("", fn.eval(""));
    }
}
