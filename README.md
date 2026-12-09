# OIDC Back-Channel Logout: logout token without a required claim

Minimal sample for a Spring Security bug report.

`BackChannelLogoutApplication` is a Spring Boot application with the standard Servlet OIDC
Back-Channel Logout configuration and one `ClientRegistration` whose JWK set URI points at a
local HTTP server. `BackChannelLogoutTest` starts that server and signs logout tokens with the
key it publishes, so the signature is valid, then omits one required claim at a time.

## Run

The build targets Java 17 (verified with JDK 25 and Maven 3.10):

```
mvn test                                # Spring Boot 4.2.0, Spring Security 7.2.0, Spring Framework 7.1.0
mvn test -Dspring-boot.version=4.0.8    # Spring Boot 4.0.8, Spring Security 7.0.7, Spring Framework 7.0.9
```

## Result

| Test | Spring Security 7.2.0 | Spring Security 7.0.7 |
| --- | --- | --- |
| `logoutTokenWithAllRequiredClaimsIsAccepted` | passes (200) | passes (200) |
| `logoutTokenWithoutRequiredClaimIsRejectedWith400`, no `events` | error: `AuthenticationServiceException: events cannot be null` | passes (400) |
| same, no `aud` | error: `AuthenticationServiceException: audience cannot be null` | passes (400) |
| same, no `jti` | error: `AuthenticationServiceException: jti cannot be empty` | passes (400) |
| `logoutTokenWithoutIssuerIsRejectedWith400`, no `iss` | error: `AuthenticationServiceException: issuer cannot be null` | error: `AuthenticationServiceException` caused by `NullPointerException` |

With Spring Security 7.2.0 the exception escapes the filter chain (token without `events`):

```
org.springframework.security.authentication.AuthenticationServiceException: events cannot be null
	at org.springframework.security.config.annotation.web.configurers.oauth2.client.OidcBackChannelLogoutAuthenticationProvider.decode(OidcBackChannelLogoutAuthenticationProvider.java:123)
	at org.springframework.security.config.annotation.web.configurers.oauth2.client.OidcBackChannelLogoutAuthenticationProvider.authenticate(OidcBackChannelLogoutAuthenticationProvider.java:97)
	at org.springframework.security.authentication.ProviderManager.authenticate(ProviderManager.java:183)
	at org.springframework.security.config.annotation.web.configurers.oauth2.client.OidcBackChannelLogoutFilter.doFilterInternal(OidcBackChannelLogoutFilter.java:104)
	...
Caused by: java.lang.IllegalArgumentException: events cannot be null
	at org.springframework.util.Assert.notNull(Assert.java:182)
	at org.springframework.security.oauth2.client.oidc.authentication.logout.LogoutTokenClaimAccessor.getEvents(LogoutTokenClaimAccessor.java:84)
	at org.springframework.security.config.annotation.web.configurers.oauth2.client.OidcBackChannelLogoutTokenValidator.validate(OidcBackChannelLogoutTokenValidator.java:71)
	...
```

With Spring Security 7.0.7 the same token is rejected with 400 and this body:

```
{"error_description":"An error occurred while attempting to decode the Jwt: events claim must not be null","error":"invalid_request","error_uri":"https://openid.net/specs/openid-connect-backchannel-1_0.html#Validation"}
```

The token without `iss` is not a regression: with 7.0.7 it fails as well, with

```
org.springframework.security.authentication.AuthenticationServiceException: Cannot invoke "java.net.URL.toExternalForm()" because the return value of "org.springframework.security.oauth2.client.oidc.authentication.logout.LogoutTokenClaimAccessor.getIssuer()" is null
	...
Caused by: java.lang.NullPointerException: Cannot invoke "java.net.URL.toExternalForm()" because the return value of "org.springframework.security.oauth2.client.oidc.authentication.logout.LogoutTokenClaimAccessor.getIssuer()" is null
	at org.springframework.security.config.annotation.web.configurers.oauth2.client.OidcBackChannelLogoutTokenValidator.validate(OidcBackChannelLogoutTokenValidator.java:79)
	...
```

## MockMvc and a running application

The test uses MockMvc, so the exception that escapes the filter chain is reported as a test
error. In a running application it reaches the servlet container, and the client receives
whatever the application's error handling produces instead of the OAuth 2.0 error response:
HTTP 500 with the error dispatch permitted, 403 with this sample's `anyRequest().authenticated()`
rule.
