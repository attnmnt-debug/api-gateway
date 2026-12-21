package com.example.apigateway.filter;

import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.ReactiveSecurityContextHolder;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

@Component
@NullMarked
public class UserLoginHeaderFilter implements GlobalFilter, Ordered {

    public static final String USER_LOGIN_HEADER = "X-User-Login";

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {

        ServerHttpRequest sanitizedRequest = exchange.getRequest().mutate()
                .headers(headers -> headers.remove(USER_LOGIN_HEADER))
                .build();
        ServerWebExchange sanitizedExchange = exchange.mutate().request(sanitizedRequest).build();

        return ReactiveSecurityContextHolder.getContext()
                .mapNotNull(SecurityContext::getAuthentication)
                .mapNotNull(this::extractLogin)
                .filter(login -> !login.isBlank())
                .map(login -> {
                    ServerHttpRequest authenticatedRequest = sanitizedExchange.getRequest().mutate()
                            .header(USER_LOGIN_HEADER, login)
                            .build();
                    return sanitizedExchange.mutate().request(authenticatedRequest).build();
                })
                .defaultIfEmpty(sanitizedExchange)
                .flatMap(chain::filter);
    }

    private @Nullable String extractLogin(Authentication authentication) {
        if (authentication instanceof JwtAuthenticationToken jwtAuth) {
            String preferredUsername = jwtAuth.getToken().getClaimAsString("preferred_username");
            return preferredUsername != null ? preferredUsername : jwtAuth.getName();
        }
        if (authentication instanceof OAuth2AuthenticationToken oauth2Auth) {
            OAuth2User principal = oauth2Auth.getPrincipal();
            if (principal != null) {
                Object preferredUsername = principal.getAttributes().get("preferred_username");
                if (preferredUsername != null) {
                    return preferredUsername.toString();
                }
            }
            return oauth2Auth.getName();
        }
        return null;
    }

    @Override
    public int getOrder() {
        return Ordered.LOWEST_PRECEDENCE;
    }
}
