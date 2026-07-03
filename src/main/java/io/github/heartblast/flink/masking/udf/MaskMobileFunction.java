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
 * Flink SQL UDF {@code mask_mobile}: masks the middle digits of Korean mobile
 * numbers (01[0/1/6/7/8/9]) while keeping the prefix and last 4 digits and any
 * '-' or space separators.
 *
 * <pre>{@code
 * CREATE TEMPORARY SYSTEM FUNCTION mask_mobile
 *   AS 'io.github.heartblast.flink.masking.udf.MaskMobileFunction' LANGUAGE JAVA;
 * }</pre>
 *
 * Stateless and thread-safe.
 */
public class MaskMobileFunction extends ScalarFunction {

    public String eval(String input) {
        return SensitiveMasker.maskMobile(input);
    }
}
