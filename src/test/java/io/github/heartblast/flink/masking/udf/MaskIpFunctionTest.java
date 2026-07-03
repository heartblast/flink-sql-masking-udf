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

/** All test data are dummy values only. IPv6 is out of scope for this version. */
class MaskIpFunctionTest {

    private final MaskIpFunction fn = new MaskIpFunction();

    @Test
    @DisplayName("masks the last IPv4 octet")
    void basic() {
        assertEquals("192.168.10.xxx", fn.eval("192.168.10.123"));
    }

    @Test
    @DisplayName("masks IPv4 embedded in a key=value string")
    void embedded() {
        assertEquals("src=192.168.10.xxx", fn.eval("src=192.168.10.123"));
    }

    @Test
    @DisplayName("does not mask an out-of-range dotted quad (false-positive guard)")
    void outOfRange() {
        assertEquals("999.999.999.999", fn.eval("999.999.999.999"));
    }

    @Test
    @DisplayName("keeps text without an IP address")
    void noPattern() {
        assertEquals("no ip here", fn.eval("no ip here"));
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
