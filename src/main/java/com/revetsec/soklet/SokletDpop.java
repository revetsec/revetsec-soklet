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

import com.google.errorprone.annotations.CheckReturnValue;
import com.revetsec.oauth.DpopAccessTokenResult;
import com.revetsec.oauth.DpopAccessTokenValidator;
import com.soklet.Request;
import org.jspecify.annotations.NonNull;

import javax.annotation.concurrent.ThreadSafe;

import static java.util.Objects.requireNonNull;

/**
 * Request transport for Soklet APIs that accept DPoP-bound access tokens (RFC 9449 section 7).
 *
 * @author <a href="https://www.revetkn.com">Mark Allen</a>
 * @since 1.2.0
 */
@ThreadSafe
public final class SokletDpop {

	private SokletDpop() {
		// Non-instantiable
	}

	/**
	 * Checks a request's {@code Authorization: DPoP} credential together with its {@code DPoP} proof.
	 * <p>
	 * Core gets the method, the undecoded path and every materialized value of both headers, including identical
	 * duplicates and differently cased field names. It never gets the request's host or forwarding headers: the API's
	 * public address is the validator's public base URI.
	 * <p>
	 * Call it once for each request, because a second call with the same proof is a replay. It sends no response.
	 *
	 * @param validator the validator shared by this API's requests
	 * @param request the resource request
	 * @return whether the credential was not presented, accepted or rejected
	 * @throws NullPointerException if an argument is null
	 * @throws com.revetsec.oauth.OAuthException if the provider, the clock or the replay cache is unavailable
	 * @throws com.revetsec.jose.JwksUnavailableException if remote signing keys are unavailable
	 * @since 1.2.0
	 */
	@CheckReturnValue
	public static @NonNull DpopAccessTokenResult accessTokenResultFor(@NonNull DpopAccessTokenValidator validator, @NonNull Request request) {
		requireNonNull(request);
		return requireNonNull(validator).validateResult(request.getHttpMethod().name(), request.getRawPath(),
				SokletOAuth.collectHeaderValues(request, "Authorization"), SokletOAuth.collectHeaderValues(request, "DPoP"));
	}
}
