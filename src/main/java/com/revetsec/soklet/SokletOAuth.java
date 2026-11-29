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

import com.revetsec.oauth.AuthorizationResponse;
import com.revetsec.oidc.OidcBackChannelLogoutResult;
import com.revetsec.oidc.OidcClient;
import com.soklet.HttpMethod;
import com.soklet.MarshaledResponse;
import com.soklet.Request;
import com.soklet.Response;
import com.soklet.ResponseCookie;
import org.jspecify.annotations.NonNull;

import javax.annotation.concurrent.ThreadSafe;
import java.net.URI;
import java.util.AbstractList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;

import static java.util.Objects.requireNonNull;

/**
 * Thin OAuth transport helpers for Soklet. Callback input remains untrusted until Revetsec core completes the
 * authorization transaction. These helpers select no provider and make no authentication or authorization decision.
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 * @since 1.0.0
 */
@ThreadSafe
public final class SokletOAuth {

	private SokletOAuth() {
		// Non-instantiable
	}

	/**
	 * Parses a callback using the route's GET or POST method. GET supplies the unchanged raw query; POST supplies
	 * the unchanged body, raw query and every materialized Content-Type value to core's form parser. No decoded
	 * query or form map is used. Other methods, including HEAD, return Rejected before callback input is
	 * inspected, even if Soklet discarded a body. The application selects the HTTP response (for example,
	 * a route-level 405) and must not load or consume pending login state for that rejection.
	 * This parsing grants no identity and does not validate pending transaction state.
	 * <p>
	 * Soklet 4 preserves header values as lists. Every materialized occurrence, including identical physical
	 * duplicates and differently cased names, is passed to core for ambiguity checks.
	 *
	 * @param request the application-routed callback request
	 * @return parsed, rejected or oversized callback outcome
	 * @throws NullPointerException if request is null
	 * @since 1.0.0
	 */
	public static @NonNull SokletOAuthCallbackResult authorizationResponseResultFor(@NonNull Request request) {
		requireNonNull(request);
		HttpMethod method = request.getHttpMethod();
		if (method != HttpMethod.GET && method != HttpMethod.POST)
			return SokletOAuthCallbackResult.fromRejected();
		if (Boolean.TRUE.equals(request.isContentTooLarge()))
			return SokletOAuthCallbackResult.fromTooLarge();
		if (method == HttpMethod.GET)
			return SokletOAuthCallbackResult.fromParseResult(AuthorizationResponse.fromQueryStringResult(request.getRawQuery().orElse("")));
		return SokletOAuthCallbackResult.fromParseResult(AuthorizationResponse.fromFormBodyResult(bodyBytesFor(request),
				collectHeaderValues(request, "Content-Type"), request.getRawQuery().orElse(null)));
	}

	/**
	 * Handles a POST to the configured relying party's back-channel logout endpoint. Only a
	 * verified token is offered to the application's synchronous session termination callback.
	 * Return true after all matching sessions have been ended, including when none match.
	 * False or a runtime exception from that callback produces HTTP 400. Every response is
	 * bodyless and carries Cache-Control: no-store. Enforce framing and time limits at ingress.
	 * @param client the relying party client for this configured endpoint
	 * @param request the routed request
	 * @param endSessions application session termination for this client
	 * @return the final HTTP response
	 * @since 1.1.0
	 */
	public static @NonNull MarshaledResponse backChannelLogoutResponseFor(@NonNull OidcClient client,
			@NonNull Request request, @NonNull Predicate<OidcBackChannelLogoutResult.@NonNull Verified> endSessions) {
		requireNonNull(client);
		requireNonNull(request);
		requireNonNull(endSessions);
		if (request.getHttpMethod() != HttpMethod.POST)
			return MarshaledResponse.withStatusCode(405)
					.headers(Map.of("Allow", List.of("POST"), "Cache-Control", List.of("no-store"))).build();
		boolean completed = false;
		if (!Boolean.TRUE.equals(request.isContentTooLarge())) {
			var result = client.verifyBackChannelLogoutResult(collectHeaderValues(request, "Content-Type"), bodyBytesFor(request));
			if (result instanceof OidcBackChannelLogoutResult.Verified verified) {
				try {
					completed = endSessions.test(verified);
				} catch (RuntimeException unavailable) {
					// Acknowledgement requires confirmed application completion.
					completed = false;
				}
			}
		}
		return MarshaledResponse.withStatusCode(completed ? 200 : 400)
				.headers(Map.of("Cache-Control", List.of("no-store"))).build();
	}

	/**
	 * Builds a 302 redirect with no-store and no-referrer headers. The application supplies a trusted destination;
	 * core remains responsible for selecting and validating provider endpoints used in its authorization flow.
	 *
	 * @param location the absolute HTTP(S) destination, without userinfo or control characters
	 * @return the redirect response
	 * @throws IllegalArgumentException if location is unsafe for an HTTP redirect
	 * @throws NullPointerException if location is null
	 * @since 1.0.0
	 */
	public static @NonNull Response redirect(@NonNull URI location) {
		return redirect(location, Set.of());
	}

	/**
	 * Builds a 302 redirect with application-owned cookies, no-store and no-referrer headers. Cookie selection
	 * and security attributes belong to the application. The destination is not derived from request headers.
	 *
	 * @param location the absolute HTTP(S) destination, without userinfo or control characters
	 * @param cookies the application's response cookies
	 * @return the redirect response
	 * @throws IllegalArgumentException if location is unsafe for an HTTP redirect
	 * @throws NullPointerException if a required argument or cookie is null
	 * @since 1.0.0
	 */
	public static @NonNull Response redirect(@NonNull URI location,
			@NonNull Set<@NonNull ResponseCookie> cookies) {
		String value = redirectLocation(requireNonNull(location));
		return Response.withStatusCode(302).cookies(List.copyOf(requireNonNull(cookies))).headers(Map.of(
				"Location", List.of(value),
				"Cache-Control", List.of("no-store"),
				"Referrer-Policy", List.of("no-referrer"))).build();
	}

	static @NonNull List<@NonNull String> collectHeaderValues(@NonNull Request request, @NonNull String name) {
		requireNonNull(request);
		requireNonNull(name);
		Map<String, List<String>> fields = request.getHeaders();
		return new AbstractList<>() {
			@Override public int size() {
				int count = 0;
				for (Map.Entry<String, List<String>> entry : fields.entrySet())
					if (name.equalsIgnoreCase(entry.getKey())) {
						int length = entry.getValue().size();
						if (count > Integer.MAX_VALUE - length) return Integer.MAX_VALUE;
						count += length;
					}
				return count;
			}
			@Override public @NonNull String get(int index) {
				if (index < 0) throw new IndexOutOfBoundsException();
				for (Map.Entry<String, List<String>> entry : fields.entrySet())
					if (name.equalsIgnoreCase(entry.getKey())) {
						List<String> values = entry.getValue();
						if (index < values.size()) return requireNonNull(values.get(index));
						index -= values.size();
					}
				throw new IndexOutOfBoundsException();
			}
		};
	}

	static byte @NonNull [] bodyBytesFor(@NonNull Request request) {
		requireNonNull(request);
		return request.getBody().orElseGet(() -> new byte[0]);
	}

	static @NonNull String redirectLocation(@NonNull URI location) {
		String scheme = location.getScheme();
		if (!location.isAbsolute() || location.isOpaque() || location.getHost() == null
				|| location.getHost().isEmpty() || location.getRawUserInfo() != null
				|| location.getPort() < -1 || location.getPort() > 65_535
				|| !("https".equalsIgnoreCase(scheme) || "http".equalsIgnoreCase(scheme)))
			throw unsafeRedirect();
		String value = location.toASCIIString();
		for (int index = 0; index < value.length(); index++) {
			char character = value.charAt(index);
			if (character <= 0x20 || character >= 0x7f)
				throw unsafeRedirect();
			if (character == '%' && index + 2 < value.length()) {
				int high = Character.digit(value.charAt(index + 1), 16);
				int low = Character.digit(value.charAt(index + 2), 16);
				int decoded = high * 16 + low;
				if (high >= 0 && low >= 0 && (decoded < 0x20 || decoded == 0x7f))
					throw unsafeRedirect();
			}
		}
		return value;
	}

	private static @NonNull IllegalArgumentException unsafeRedirect() {
		return new IllegalArgumentException("OAuth redirect requires a safe absolute HTTP(S) URI without userinfo");
	}
}
