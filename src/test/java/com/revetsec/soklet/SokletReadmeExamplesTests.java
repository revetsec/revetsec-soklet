/*
 * Copyright 2026 Revetware LLC.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.revetsec.soklet;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.regex.Pattern;
import javax.tools.ToolProvider;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Compile the README code itself against the same adapter and platform as the consumer. */
final class SokletReadmeExamplesTests {
    @Test void dpopIssuanceAndScimExamplesCompile(@TempDir @NonNull Path directory) throws Exception {
        String guide = Files.readString(Path.of("README.md"));
        Path examples = directory.resolve("ReadmeExamples.java");
        Files.writeString(examples, """
                import com.revetsec.BrowserBinding;
                import com.revetsec.oauth.DpopAccessTokenResult;
                import com.revetsec.oauth.DpopAccessTokenValidator;
                import com.revetsec.oauth.DpopChallenge;
                import com.revetsec.oauth.DpopReplayCache;
                import com.revetsec.oauth.JwtAccessTokenValidator;
                import com.revetsec.oauth.VerifiedAccessToken;
                import com.revetsec.oauth.server.*;
                import com.revetsec.scim.*;
                import com.revetsec.soklet.*;
                import com.soklet.*;
                import java.net.URI;
                import java.util.*;
                abstract class ReadmeExamples {
                    abstract MarshaledResponse handleParsedResource(ScimResourceParseResult parsed);
                    abstract MarshaledResponse serveReport(VerifiedAccessToken token);
                    DpopAccessTokenValidator dpopValidator(DpopReplayCache replayCache) {
                        %s
                        return dpop;
                    }
                    MarshaledResponse dpopRequest(DpopAccessTokenValidator dpop, Request request) {
                        %s
                    }
                    MarshaledResponse token(OAuthAuthorizationServer server, Request request) {
                        %s
                    }
                    void routes(OAuthAuthorizationServer server, Request request, BrowserBinding browserBinding) {
                        %s
                    }
                    MarshaledResponse scim(ScimServiceProvider provider, ScimResourceType users, Request request) {
                        %s
                    }
                }
                """.formatted(snippet(guide, "dpop-validator"), snippet(guide, "dpop-request"), snippet(guide, "token"), snippet(guide, "routes"), snippet(guide, "scim")));
        String classpath = System.getProperty("surefire.test.class.path", System.getProperty("java.class.path"));
        assertEquals(0, java.util.Objects.requireNonNull(ToolProvider.getSystemJavaCompiler()).run(null, null, null,
                "--release", "21", "-proc:none", "-classpath", classpath, "-d", directory.toString(), examples.toString()));
    }

    private static @NonNull String snippet(@NonNull String guide, @NonNull String name) {
        var match = Pattern.compile("(?ms)^<!-- compile-example: " + Pattern.quote(name)
                + " -->\\R```java\\R(.*?)^```$").matcher(guide);
        assertTrue(match.find(), () -> "Missing Java example " + name);
        return match.group(1);
    }
}
