package com.quizmaster.api_gateway.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;

/**
 * The gateway pulls in spring-boot-starter-security, so without an explicit
 * chain Boot applies its defaults — form login that redirects every request to
 * /login (the ERR_TOO_MANY_REDIRECTS loop).
 *
 * Authentication at the edge is done by {@link com.quizmaster.api_gateway.security.JwtAuthFilter}
 * (a plain servlet filter that verifies the JWT and forwards X-User-* headers),
 * NOT by Spring Security — so here we simply permit everything and disable the
 * default login/basic/csrf machinery. CORS is handled by the CorsFilter bean
 * (see CorsConfig), which runs ahead of this chain.
 */
@Configuration
@EnableWebSecurity
public class SecurityConfig {

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
                .csrf(AbstractHttpConfigurer::disable)
                .cors(AbstractHttpConfigurer::disable)
                .formLogin(AbstractHttpConfigurer::disable)
                .httpBasic(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable)
                .sessionManagement(session -> session
                        .sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(auth -> auth.anyRequest().permitAll());

        return http.build();
    }
}
