package com.scrapplatform.scrap_auth_service.service.jwt;

import com.scrapplatform.scrap_auth_service.config.JwtProperties;
import com.scrapplatform.scrap_auth_service.entity.RefreshToken;
import com.scrapplatform.scrap_auth_service.entity.User;
import com.scrapplatform.scrap_auth_service.exception.InvalidRefreshTokenException;
import com.scrapplatform.scrap_auth_service.repository.RefreshTokenRepository;
import jakarta.transaction.Transactional;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;

@Service
public class RefreshTokenService {
    private final RefreshTokenRepository refreshTokenRepository;
    private final JwtProperties jwtProperties;
    private final SecureRandom secureRandom = new SecureRandom();

    public RefreshTokenService(RefreshTokenRepository refreshTokenRepository,
                               JwtProperties jwtProperties){
        this.refreshTokenRepository = refreshTokenRepository;
        this.jwtProperties = jwtProperties;
    }

    @Transactional
    public String generateRefreshToken(User user){
        //generate 32 cryptographically secure random bytes
        byte[] randomBytes = new byte[32];
        secureRandom.nextBytes(randomBytes);
        //convert bytes into a URL-safe token
        String rawToken = Base64.getUrlEncoder()
                .withoutPadding()
                .encodeToString(randomBytes);
        //Hash the token before storing it
        String tokenHash = hashToken(rawToken);

        RefreshToken refreshToken = new RefreshToken();
        refreshToken.setUser(user);
        refreshToken.setTokenHash(tokenHash);
        refreshToken.setExpiresAt(
                Instant.now().plus(jwtProperties.refreshTokenExpiry())
        );
        refreshToken.setRevoked(false);
        refreshTokenRepository.save(refreshToken);
        return rawToken;
    }

    @Transactional
    public RotationResult rotateRefreshToken(String rawToken){
        String tokenHash = hashToken(rawToken);

        RefreshToken existingToken = refreshTokenRepository
                .findByTokenHash(tokenHash)
                .orElseThrow(()->
                        new InvalidRefreshTokenException(
                                "Invalid refresh token"
                        ));
        if(existingToken.isRevoked()){
            throw new InvalidRefreshTokenException(
                    "Refresh token has already been revoked"
            );
        }

        if(!existingToken.getExpiresAt().isAfter(Instant.now())){
            throw new InvalidRefreshTokenException(
                    "Refresh token has expired"
            );
        }

        User user = existingToken.getUser();

        //revoked the old refresh token
        existingToken.setRevoked(true);
        refreshTokenRepository.save(existingToken);

        //Generate a new refresh token
        String newRefreshToken  = generateRefreshToken(user);
        return new RotationResult(user, newRefreshToken);
    }

    @Transactional
    public  void revokeRefreshToken(String rawToken){
        String tokenHash = hashToken(rawToken);

        RefreshToken existingToken = refreshTokenRepository
                .findByTokenHash(tokenHash)
                .orElseThrow(()->
                        new InvalidRefreshTokenException(
                                "Invalid refresh token"
                        ));
        if(!existingToken.isRevoked()){
            existingToken.setRevoked(true);
            refreshTokenRepository.save(existingToken);
        }
    }

    private String hashToken(String token){
        try{
            MessageDigest digest =
                    MessageDigest.getInstance("SHA-256");

            byte[] hash = digest.digest(
                    token.getBytes(StandardCharsets.UTF_8)
            );
            return Base64.getEncoder().encodeToString(hash);
        }catch(NoSuchAlgorithmException exception){
            throw new IllegalStateException(
                    "Unable  to hash refresh token", exception
            );
        }
    }

    public record RotationResult(
            User user,
            String refreshToken
    ){}
}
