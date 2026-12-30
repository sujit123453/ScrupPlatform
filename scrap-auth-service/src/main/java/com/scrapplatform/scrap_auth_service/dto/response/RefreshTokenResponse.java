package com.scrapplatform.scrap_auth_service.dto.response;

public record RefreshTokenResponse(
        String userId,
        String role,
        String accessToken,
        String refreshToken,
        String tokenType,
        long expiresIn

) {
}
