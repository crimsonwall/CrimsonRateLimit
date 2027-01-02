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
package com.crimsonwall.crimsonratelimit.mcp;

import com.crimsonwall.crimsonratelimit.ExtensionCrimsonRateLimit;
import java.util.List;
import java.util.Map;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.extension.Extension;
import org.parosproxy.paros.extension.ExtensionAdaptor;
import org.parosproxy.paros.extension.ExtensionHook;
import org.zaproxy.addon.mcp.ExtensionMcp;

/** Loads only with the MCP add-on. It registers the tools of this add-on. */
public class ExtensionCrimsonRateLimitMcp extends ExtensionAdaptor {

    public static final String NAME = "ExtensionCrimsonRateLimitMcp";

    private McpBridge bridge;

    public ExtensionCrimsonRateLimitMcp() {
        super(NAME);
    }

    @Override
    public List<Class<? extends Extension>> getDependencies() {
        return List.of(ExtensionCrimsonRateLimit.class, ExtensionMcp.class);
    }

    private static <T extends Extension> T extension(Class<T> c) {
        return Control.getSingleton().getExtensionLoader().getExtension(c);
    }

    @Override
    public void hook(ExtensionHook extensionHook) {
        super.hook(extensionHook);
        bridge = new McpBridge(extension(ExtensionMcp.class).getToolRegistry(), "ratelimit");
        bridge.add(
                "probe",
                "Measures the rate limit of one in-scope URL. Sends many requests. Probing must be enabled in the Crimson RateLimit options.",
                "login",
                "changes-state",
                Map.of("url", "URL to probe"),
                List.of("url"),
                args ->
                        McpBridge.action(
                                "crimsonratelimit", "probeUrl",
                                Map.of("url", McpBridge.requireScope(args.get("url")))));
        bridge.add(
                "hosts",
                "Gets the rate limit state of each host.",
                "",
                "read-only",
                Map.of(),
                List.of(),
                args -> McpBridge.view("crimsonratelimit", "hosts", Map.of()));
    }

    @Override
    public boolean canUnload() {
        return true;
    }

    @Override
    public void unload() {
        if (bridge != null) {
            bridge.removeAll();
        }
    }

    @Override
    public String getUIName() {
        return "CrimsonRateLimit MCP support";
    }

    @Override
    public String getDescription() {
        return "Gives AI clients the tools of CrimsonRateLimit.";
    }
}
