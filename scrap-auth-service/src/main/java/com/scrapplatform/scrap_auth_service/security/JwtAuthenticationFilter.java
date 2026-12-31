package com.scrapplatform.scrap_auth_service.security;

import com.scrapplatform.scrap_auth_service.enums.Role;
import com.scrapplatform.scrap_auth_service.service.jwt.JwtService;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.apache.tomcat.util.http.parser.Authorization;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.List;
import java.util.UUID;

public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private final JwtService jwtService;
    public JwtAuthenticationFilter(JwtService jwtService){
         this.jwtService = jwtService;
    }
    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain) throws ServletException, IOException {
            String authorizationHeader = request.getHeader("Authorization");
            if(authorizationHeader == null || !authorizationHeader.startsWith("Bearer ")){
                filterChain.doFilter(request,response);
                return;
            }

            String token = authorizationHeader.substring(7);

            try {
                Claims claims = jwtService.extractAllClaims(token);
                UUID userId = UUID.fromString(claims.getSubject());
                String roleValue = claims.get("role", String.class);

                Role role = Role.valueOf(roleValue);

                var authorities = List.of(
                        new SimpleGrantedAuthority("ROLE_" + role.name())
                );

                var authentication =
                        new UsernamePasswordAuthenticationToken(
                                userId,
                                null,
                                authorities
                        );
                SecurityContextHolder.getContext()
                        .setAuthentication(authentication);
            }catch(JwtException | IllegalArgumentException exception){
                SecurityContextHolder.clearContext();
            }
            filterChain.doFilter(request,response);
    }
}
