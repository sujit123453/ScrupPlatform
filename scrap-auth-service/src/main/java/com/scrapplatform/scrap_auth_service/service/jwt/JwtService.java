package com.scrapplatform.scrap_auth_service.service.jwt;

import com.scrapplatform.scrap_auth_service.config.JwtProperties;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.time.Instant;
import java.util.Date;
import java.util.UUID;

@Service
public class JwtService {
    private final JwtProperties jwtProperties;
    private final SecretKey signingKey;

    public JwtService(JwtProperties jwtProperties){
        this.jwtProperties = jwtProperties;
        this.signingKey = Keys.hmacShaKeyFor(
                Decoders.BASE64URL.decode(jwtProperties.secret())
        );
    }

    public String generateAccessToken(UUID userId, String role){
        Instant now = Instant.now();
        Instant expiry = now.plus(jwtProperties.accessTokenExpiry());

        return Jwts.builder()
                .subject(userId.toString())
                .claim("role", role)
                .issuedAt(Date.from(now))
                .expiration(Date.from(expiry))
                .signWith(signingKey)
                .compact();
    }

    public Claims extractAllClaims(String token){
        return Jwts.parser()
                .verifyWith(signingKey)
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }

    public boolean isTokenValid(String token){
        try {
            extractAllClaims(token);
            return true;
        }catch(JwtException | IllegalArgumentException exception){
            return false;
        }
    }

    public UUID extractUserId(String token){
        Claims claims = extractAllClaims(token);
        return UUID.fromString(claims.getSubject());
    }

    public String extractRole(String token){
        Claims claims = extractAllClaims(token);
        return claims.get("role", String.class);
    }
}
