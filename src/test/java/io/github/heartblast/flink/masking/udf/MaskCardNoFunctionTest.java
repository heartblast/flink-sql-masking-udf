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
class MaskCardNoFunctionTest {

    private final MaskCardNoFunction fn = new MaskCardNoFunction();

    @Test
    @DisplayName("masks hyphenated 16-digit card")
    void hyphenated() {
        assertEquals("1234-****-****-3456", fn.eval("1234-5678-9012-3456"));
    }

    @Test
    @DisplayName("masks contiguous 16-digit card")
    void contiguous() {
        assertEquals("1234********3456", fn.eval("1234567890123456"));
    }

    @Test
    @DisplayName("masks space-separated card")
    void spaced() {
        assertEquals("1234 **** **** 3456", fn.eval("1234 5678 9012 3456"));
    }

    @Test
    @DisplayName("masks card embedded in a key=value string")
    void embedded() {
        assertEquals("card=1234-****-****-3456", fn.eval("card=1234-5678-9012-3456"));
    }

    @Test
    @DisplayName("keeps a short number that is not a card candidate")
    void tooShort() {
        assertEquals("1234", fn.eval("1234"));
    }

    @Test
    @DisplayName("keeps text without a card number")
    void noPattern() {
        assertEquals("no card here", fn.eval("no card here"));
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
