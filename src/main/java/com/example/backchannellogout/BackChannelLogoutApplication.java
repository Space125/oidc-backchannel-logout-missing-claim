package com.example.backchannellogout;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.web.SecurityFilterChain;

import static org.springframework.security.config.Customizer.withDefaults;

@SpringBootApplication
@EnableWebSecurity
public class BackChannelLogoutApplication {

    public static void main(String[] args) {
        SpringApplication.run(BackChannelLogoutApplication.class, args);
    }

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
                .authorizeHttpRequests(authorize -> authorize.anyRequest().authenticated())
                // The configuration from the reference documentation, nothing custom
                .oidcLogout(logout -> logout.backChannel(withDefaults()));
        return http.build();
    }

    @Bean
    ClientRegistrationRepository clientRegistrationRepository(@Value("${sample.jwk-set-uri}") String jwkSetUri) {
        return new InMemoryClientRegistrationRepository(
                ClientRegistration.withRegistrationId("sample")
                        .clientId("rp")
                        .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                        .redirectUri("{baseUrl}/login/oauth2/code/sample")
                        .scope("openid")
                        .authorizationUri("https://op.example.com/authorize")
                        .tokenUri("https://op.example.com/token")
                        // The test points this at a local server that serves the key it signs logout tokens with
                        .jwkSetUri(jwkSetUri)
                        .issuerUri("https://op.example.com")
                        .build());
    }
}
