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

import io.github.heartblast.flink.masking.SensitiveMasker;
import org.apache.flink.table.functions.ScalarFunction;

/**
 * Flink SQL UDF {@code mask_ip}: masks the last octet of an IPv4 address
 * (e.g. {@code 192.168.10.123} -> {@code 192.168.10.xxx}).
 *
 * <p>IPv6 is out of scope for this version (TODO: add IPv6 support). Text that is
 * not a valid dotted-quad is left unchanged.
 *
 * <pre>{@code
 * CREATE TEMPORARY SYSTEM FUNCTION mask_ip
 *   AS 'io.github.heartblast.flink.masking.udf.MaskIpFunction' LANGUAGE JAVA;
 * }</pre>
 *
 * Stateless and thread-safe.
 */
public class MaskIpFunction extends ScalarFunction {

    public String eval(String input) {
        return SensitiveMasker.maskIp(input);
    }
}
