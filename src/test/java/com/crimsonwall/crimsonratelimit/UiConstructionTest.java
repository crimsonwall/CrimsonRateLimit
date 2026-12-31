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

import org.zaproxy.zap.utils.ZapXmlConfiguration;
import org.parosproxy.paros.model.OptionsParam;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonratelimit.config.CrimsonRateLimitParam;
import com.crimsonwall.crimsonratelimit.throttle.Profiles;
import com.crimsonwall.crimsonratelimit.ui.OptionsCrimsonRateLimitPanel;
import java.awt.Component;
import java.awt.Container;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.ResourceBundle;
import javax.swing.AbstractButton;
import javax.swing.JLabel;
import javax.swing.JSpinner;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.extension.ExtensionHook;
import org.parosproxy.paros.model.Model;
import org.zaproxy.zap.model.GenericScanner2;
import org.zaproxy.zap.model.ScanController;
import org.zaproxy.zap.utils.I18N;

/**
 * Builds every panel of the add-on without a window. A headless ZAP does not build them, so only
 * this test finds a fault that stops the load in the desktop application.
 */
class UiConstructionTest {

    @BeforeAll
    static void registerMessages() {
        Model.getSingleton();
        if (Constant.messages == null) {
            Constant.messages = new I18N(Locale.ENGLISH);
        }
        if (!Constant.messages.containsKey("crimsonratelimit.desc")) {
            Constant.messages.addMessageBundle(
                    "crimsonratelimit",
                    ResourceBundle.getBundle(
                            "com.crimsonwall.crimsonratelimit.resources.Messages",
                            Locale.ENGLISH,
                            UiConstructionTest.class.getClassLoader()));
        }
    }

    // Collects the component and all its children.
    private static List<Component> tree(Component root, List<Component> out) {
        out.add(root);
        if (root instanceof Container container) {
            for (Component child : container.getComponents()) {
                tree(child, out);
            }
        }
        return out;
    }

    // ZAP shows "!key!" for a message key that does not exist.
    private static void assertNoMissingText(Component root) {
        for (Component component : tree(root, new ArrayList<>())) {
            String text =
                    component instanceof JLabel label
                            ? label.getText()
                            : component instanceof AbstractButton button ? button.getText() : null;
            assertFalse(text != null && text.matches("!.+!"), text);
        }
    }

    // The hook method adds the view parts only when ZAP has a view, so the test calls them.
    private static ExtensionCrimsonRateLimit hooked() {
        ExtensionCrimsonRateLimit extension = new ExtensionCrimsonRateLimit();
        ExtensionHook hook = new ExtensionHook(Model.getSingleton(), null);
        extension.hook(hook);
        extension.addViewComponents(hook);
        return extension;
    }

    // ZAP gives each options page the full option set, not the part of one add-on.
    private static OptionsParam optionsWith(CrimsonRateLimitParam param) {
        param.load(new ZapXmlConfiguration());
        OptionsParam options = new OptionsParam();
        options.addParamSet(param);
        return options;
    }

    // The page must read from the part of the set, and it must write back to it.
    @Test
    void theOptionsPageReadsAndWritesThePartOfTheFullSet() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    ExtensionCrimsonRateLimit extension = hooked();
                    try {
                        OptionsCrimsonRateLimitPanel options = extension.getOptionsPanel();
                        CrimsonRateLimitParam param = new CrimsonRateLimitParam();
                        OptionsParam all = optionsWith(param);
                        param.setExcludedHosts("crimsonwall.com");
                        options.initParam(all);
                        param.setExcludedHosts("");
                        assertDoesNotThrow(() -> options.saveParam(all));
                        assertEquals("crimsonwall.com", param.getExcludedHosts());
                    } finally {
                        extension.unload();
                    }
                });
    }

    @Test
    void everyPanelIsBuiltAndTheOptionsRoundTrip() throws Exception {
        UIManager.getDefaults();
        SwingUtilities.invokeAndWait(
                () -> {
                    ExtensionCrimsonRateLimit extension = hooked();
                    try {
                        OptionsCrimsonRateLimitPanel options = extension.getOptionsPanel();
                        OptionsParam all = optionsWith(new CrimsonRateLimitParam());
                        options.initParam(all);
                        assertDoesNotThrow(() -> options.validateParam(all));
                        assertDoesNotThrow(() -> options.saveParam(all));
                        assertNoMissingText(options);
                        assertNoMissingText(extension.getStatusPanel());
                    } finally {
                        extension.unload();
                    }
                });
    }

    @Test
    void everyProfileAndSpinnerStepKeepsTheValueTypes() throws Exception {
        SwingUtilities.invokeAndWait(
                () -> {
                    ExtensionCrimsonRateLimit extension = hooked();
                    try {
                        OptionsCrimsonRateLimitPanel options = extension.getOptionsPanel();
                        CrimsonRateLimitParam param = new CrimsonRateLimitParam();
                        OptionsParam all = optionsWith(param);
                        for (String profile : Profiles.selectableNames()) {
                            param.setProfile(profile);
                            options.initParam(all);
                        }
                        // A step or typed text gives a new value. Each listener must accept it.
                        for (Component component : tree(options, new ArrayList<>())) {
                            if (component instanceof JSpinner spinner) {
                                Object next = spinner.getNextValue();
                                if (next != null) {
                                    spinner.setValue(next);
                                }
                            }
                        }
                        assertDoesNotThrow(() -> options.saveParam(all));
                    } finally {
                        extension.unload();
                    }
                });
    }

    // Returns an object that answers the named methods of an interface.
    private static <T> T answering(Class<T> type, Map<String, Object> answers) {
        return type.cast(
                Proxy.newProxyInstance(
                        type.getClassLoader(),
                        new Class<?>[] {type},
                        (proxy, method, args) -> answers.get(method.getName())));
    }

    private static ScanController<?> controllerWith(int... runningIds) {
        List<GenericScanner2> scans = new ArrayList<>();
        for (int id : runningIds) {
            scans.add(
                    answering(
                            GenericScanner2.class, Map.of("getScanId", id, "isStopped", false)));
        }
        return answering(ScanController.class, Map.of("getActiveScans", scans));
    }

    @Test
    void otherScanRunsIgnoresTheStoppedScan() {
        assertFalse(ExtensionCrimsonRateLimit.otherScanRuns(controllerWith(), "1"));
        assertFalse(ExtensionCrimsonRateLimit.otherScanRuns(controllerWith(1), "1"));
        assertTrue(ExtensionCrimsonRateLimit.otherScanRuns(controllerWith(1, 2), "1"));
        assertEquals(true, ExtensionCrimsonRateLimit.otherScanRuns(controllerWith(2), null));
    }
}
