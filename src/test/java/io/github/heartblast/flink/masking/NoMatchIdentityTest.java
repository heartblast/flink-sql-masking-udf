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

import static org.junit.jupiter.api.Assertions.assertSame;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Pins the no-match fast path: a row with nothing to mask must come back as the same
 * instance, i.e. without a buffer allocation or a copy of the row.
 *
 * <p>Reference identity is <b>not</b> part of the public contract of these functions --
 * callers must keep comparing by value. These assertions exist only so that a future edit
 * cannot quietly reintroduce the build-and-copy path for the common case, which is where
 * the bulk of this library's allocation used to go.
 */
class NoMatchIdentityTest {

    private static final String[] CLEAN = {
        "just a normal log line",
        "no sensitive data here",
        "GET /api/v1/orders 200 12ms",
        "level=info msg=\"cache warmed\" shard=7",
        "com.example.Bar@1b6d3586",
        "x".repeat(4000),
        "A1b2C3d4".repeat(200),
        "가나다라 마바사",
    };

    @Test
    @DisplayName("rows with nothing to mask are returned as the same instance")
    void cleanRowsAreIdentity() {
        for (String in : CLEAN) {
            assertSame(in, SensitiveMasker.maskAll(in), () -> "maskAll copied " + MaskingCorpus.escape(in));
            assertSame(in, SensitiveMasker.maskRrn(in), () -> "maskRrn copied " + MaskingCorpus.escape(in));
            assertSame(in, SensitiveMasker.maskMobile(in), () -> "maskMobile copied " + MaskingCorpus.escape(in));
            assertSame(in, SensitiveMasker.maskEmail(in), () -> "maskEmail copied " + MaskingCorpus.escape(in));
            assertSame(in, SensitiveMasker.maskCardNo(in), () -> "maskCardNo copied " + MaskingCorpus.escape(in));
            assertSame(in, SensitiveMasker.maskAccountNo(in), () -> "maskAccountNo copied " + MaskingCorpus.escape(in));
            assertSame(in, SensitiveMasker.maskIp(in), () -> "maskIp copied " + MaskingCorpus.escape(in));
        }
    }

    @Test
    @DisplayName("a row that opens a gate but has no match is still identity")
    void gateOpenButNoMatchIsIdentity() {
        // 13-digit run opens the RRN/card gate; the RRN date is implausible and the
        // trailing text stops the card pattern from matching a longer token.
        String rrnGateOpen = "id=9913011234567 end";
        assertSame(rrnGateOpen, SensitiveMasker.maskMobile(rrnGateOpen));
        // dotQuads >= 3 opens the IPv4 gate, but no octet quad is present.
        String dotsButNoIp = "v1.2.3 build 4.5.6.x 7.8.9";
        assertSame(dotsButNoIp, SensitiveMasker.maskIp(dotsButNoIp));
        // '@' opens the email gate, but there is no address.
        String atButNoEmail = "com.example.Bar@1b6d3586 and user@localhost";
        assertSame(atButNoEmail, SensitiveMasker.maskEmail(atButNoEmail));
    }
}
