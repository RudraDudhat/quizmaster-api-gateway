package com.quizmaster.api_gateway.security;

import io.jsonwebtoken.Claims;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.stereotype.Component;
import org.springframework.util.AntPathMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;
import java.util.Set;

/**
 * Gateway-level JWT verification.
 *
 * Every request passing through the gateway (except the public paths below)
 * must carry a valid Bearer access token. On success the user's identity is
 * forwarded to downstream services as X-User-* headers, so they never have
 * to parse the JWT themselves.
 */
@Component
@RequiredArgsConstructor
public class JwtAuthFilter extends OncePerRequestFilter {

    public static final String HEADER_USER_ID = "X-User-Id";
    public static final String HEADER_USER_EMAIL = "X-User-Email";
    public static final String HEADER_USER_ROLE = "X-User-Role";

    private static final Set<String> FORWARDED_IDENTITY_HEADERS = Set.of(
            HEADER_USER_ID.toLowerCase(),
            HEADER_USER_EMAIL.toLowerCase(),
            HEADER_USER_ROLE.toLowerCase());

    /** Paths reachable without a token. Keep in sync with auth-service SecurityConfig. */
    private static final List<String> PUBLIC_PATHS = List.of(
            "/api/v1/auth/register",
            "/api/v1/auth/login",
            "/api/v1/auth/refresh",
            "/api/v1/auth/forgot-password",
            "/api/v1/auth/reset-password",
            "/api/v1/auth/password-reset/**",
            "/oauth2/**",
            "/login/oauth2/**",
            "/actuator/health",
            "/actuator/health/**");

    private final JwtService jwtService;
    private final AntPathMatcher pathMatcher = new AntPathMatcher();

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        // CORS preflight requests carry no Authorization header by design
        if (HttpMethod.OPTIONS.matches(request.getMethod())) {
            return true;
        }
        String path = request.getRequestURI();
        return PUBLIC_PATHS.stream().anyMatch(p -> pathMatcher.match(p, path));
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain) throws ServletException, IOException {

        String authHeader = request.getHeader(HttpHeaders.AUTHORIZATION);

        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            reject(response, "Missing or malformed Authorization header");
            return;
        }

        String token = authHeader.substring(7);

        Claims claims;
        try {
            claims = jwtService.extractClaims(token); // verifies signature + expiry
        } catch (Exception e) {
            reject(response, "Invalid or expired token");
            return;
        }

        // Refresh tokens have subject "refresh" and no role claim —
        // they must never be usable as access tokens.
        String role = claims.get("role", String.class);
        Object userId = claims.get("userId");
        if (role == null || userId == null) {
            reject(response, "Token is not a valid access token");
            return;
        }

        // Forward identity downstream; strip any client-supplied X-User-* headers
        // first so nobody can spoof an identity by setting them manually.
        IdentityForwardingRequest wrapped = new IdentityForwardingRequest(
                request, String.valueOf(userId), claims.getSubject(), role);

        filterChain.doFilter(wrapped, response);
    }

    private void reject(HttpServletResponse response, String message) throws IOException {
        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        response.setContentType("application/json");
        response.getWriter().write("{\"error\":\"Unauthorized\",\"message\":\"" + message + "\"}");
    }

    /**
     * Request wrapper that hides incoming X-User-* headers (anti-spoofing)
     * and injects the verified identity extracted from the JWT.
     */
    private static class IdentityForwardingRequest extends HttpServletRequestWrapper {

        private final String userId;
        private final String email;
        private final String role;

        IdentityForwardingRequest(HttpServletRequest request, String userId, String email, String role) {
            super(request);
            this.userId = userId;
            this.email = email;
            this.role = role;
        }

        @Override
        public String getHeader(String name) {
            if (HEADER_USER_ID.equalsIgnoreCase(name)) return userId;
            if (HEADER_USER_EMAIL.equalsIgnoreCase(name)) return email;
            if (HEADER_USER_ROLE.equalsIgnoreCase(name)) return role;
            return super.getHeader(name);
        }

        @Override
        public Enumeration<String> getHeaders(String name) {
            if (HEADER_USER_ID.equalsIgnoreCase(name)) return Collections.enumeration(List.of(userId));
            if (HEADER_USER_EMAIL.equalsIgnoreCase(name)) return Collections.enumeration(List.of(email));
            if (HEADER_USER_ROLE.equalsIgnoreCase(name)) return Collections.enumeration(List.of(role));
            return super.getHeaders(name);
        }

        @Override
        public Enumeration<String> getHeaderNames() {
            java.util.LinkedHashSet<String> names = new java.util.LinkedHashSet<>();
            Enumeration<String> original = super.getHeaderNames();
            while (original.hasMoreElements()) {
                String n = original.nextElement();
                if (!FORWARDED_IDENTITY_HEADERS.contains(n.toLowerCase())) {
                    names.add(n);
                }
            }
            names.add(HEADER_USER_ID);
            names.add(HEADER_USER_EMAIL);
            names.add(HEADER_USER_ROLE);
            return Collections.enumeration(names);
        }
    }
}