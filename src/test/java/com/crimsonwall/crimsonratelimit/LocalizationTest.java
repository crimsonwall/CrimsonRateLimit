/*
 * CrimsonRateLimit - adaptive 429-aware request pacing for ZAP.
 *
 * Renico Koen / Crimson Wall / 2026.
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
package com.crimsonwall.crimsonratelimit;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.text.MessageFormat;
import java.util.Locale;
import java.util.ResourceBundle;
import org.junit.jupiter.api.Test;

/** Verifies bundled translations load and keep MessageFormat placeholders intact. */
class LocalizationTest {

    private static final String BASE = "com.crimsonwall.crimsonratelimit.resources.Messages";

    @Test
    void localizedBundlesLoadAndTranslateCoreUiStrings() {
        ResourceBundle english = ResourceBundle.getBundle(BASE, Locale.ENGLISH);
        for (String language : new String[] {"es", "fr", "de"}) {
            ResourceBundle bundle = ResourceBundle.getBundle(BASE, Locale.forLanguageTag(language));
            String translatedName = bundle.getString("crimsonratelimit.alert.name");
            assertFalse(
                    english.getString("crimsonratelimit.alert.name").equals(translatedName),
                    language + " should translate the alert name");
            assertTrue(translatedName.length() > 3);

            // MessageFormat must still substitute placeholders after localization.
            String preview =
                    MessageFormat.format(
                            bundle.getString("crimsonratelimit.options.timing.preview"),
                            "a", 5, 2, "50 ms");
            assertTrue(preview.contains("a"), language + " preview placeholder 0");
            assertTrue(preview.contains("5"), language + " preview placeholder 1");
            assertTrue(preview.contains("50 ms"), language + " preview placeholder 3");

            String otherInfo =
                    MessageFormat.format(
                            bundle.getString("crimsonratelimit.alert.otherInfo"),
                            "host:443", 429, "Cloudflare", "30 s", "600 ms", "-", 2);
            assertTrue(otherInfo.contains("host:443"));
            assertTrue(otherInfo.contains("429"));
            assertTrue(otherInfo.contains("Cloudflare"));

            String failure =
                    MessageFormat.format(
                            bundle.getString("crimsonratelimit.panel.export.failed"), "boom");
            assertTrue(failure.contains("boom"), language + " export failure placeholder");
            assertFalse(failure.contains("''"), language + " doubled quote leaked");
        }
    }
}
