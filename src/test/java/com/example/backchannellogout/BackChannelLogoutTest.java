package com.example.backchannellogout;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * OIDC Back-Channel Logout with a logout token that is signed by a key of the registration's JWK set
 * but lacks a required claim.
 */
@SpringBootTest
@AutoConfigureMockMvc
class BackChannelLogoutTest {

    private static final String ISSUER = "https://op.example.com";
    private static final String CLIENT_ID = "rp";

    private static final RSAKey SIGNING_KEY = generateSigningKey();

    /** Serves the public key: the application trusts the key the tests sign logout tokens with. */
    private static final HttpServer JWKS_SERVER = startJwksServer();

    @DynamicPropertySource
    static void jwkSetUri(DynamicPropertyRegistry registry) {
        registry.add("sample.jwk-set-uri", () -> "http://127.0.0.1:%d/jwks".formatted(JWKS_SERVER.getAddress().getPort()));
    }

    @Autowired
    private MockMvc mockMvc;

    @AfterAll
    static void stopJwksServer() {
        JWKS_SERVER.stop(0);
    }

    @Test
    void logoutTokenWithAllRequiredClaimsIsAccepted() throws Exception {
        backChannelLogout(logoutToken(null)).andExpect(status().isOk());
    }

    @ParameterizedTest
    @ValueSource(strings = {"events", "aud", "jti"})
    void logoutTokenWithoutRequiredClaimIsRejectedWith400(String absentClaim) throws Exception {
        backChannelLogout(logoutToken(absentClaim)).andExpect(status().isBadRequest());
    }

    /**
     * Not a regression: with 7.0.7 this token fails the same way, with a NullPointerException
     * from the validator instead of an IllegalArgumentException.
     */
    @Test
    void logoutTokenWithoutIssuerIsRejectedWith400() throws Exception {
        backChannelLogout(logoutToken("iss")).andExpect(status().isBadRequest());
    }

    private org.springframework.test.web.servlet.ResultActions backChannelLogout(String logoutToken) throws Exception {
        return mockMvc.perform(post("/logout/connect/back-channel/sample")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .param("logout_token", logoutToken));
    }

    /**
     * @param absentClaim name of the claim to leave out, {@code null} for a token with all required claims
     */
    private static String logoutToken(String absentClaim) throws JOSEException {
        JWTClaimsSet.Builder claims = new JWTClaimsSet.Builder()
                .claim("iss", ISSUER)
                .claim("aud", List.of(CLIENT_ID))
                .claim("sub", "user")
                .claim("sid", "session")
                .issueTime(new Date())
                .claim("jti", UUID.randomUUID().toString())
                .claim("events", Map.of("http://schemas.openid.net/event/backchannel-logout", Map.of()));
        if (absentClaim != null) {
            // A null value removes the claim
            claims.claim(absentClaim, null);
        }

        SignedJWT jwt = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(SIGNING_KEY.getKeyID()).build(),
                claims.build());
        jwt.sign(new RSASSASigner(SIGNING_KEY));
        return jwt.serialize();
    }

    private static RSAKey generateSigningKey() {
        try {
            return new RSAKeyGenerator(2048).keyID("sample").generate();
        } catch (JOSEException ex) {
            throw new IllegalStateException(ex);
        }
    }

    private static HttpServer startJwksServer() {
        byte[] jwkSet = new JWKSet(SIGNING_KEY.toPublicJWK()).toString().getBytes(StandardCharsets.UTF_8);
        try {
            HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            server.createContext("/jwks", exchange -> {
                exchange.getResponseHeaders().add("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, jwkSet.length);
                exchange.getResponseBody().write(jwkSet);
                exchange.close();
            });
            server.start();
            return server;
        } catch (IOException ex) {
            throw new IllegalStateException(ex);
        }
    }
}
