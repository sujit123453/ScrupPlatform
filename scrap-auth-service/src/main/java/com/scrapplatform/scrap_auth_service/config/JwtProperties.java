package com.scrapplatform.scrap_auth_service.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;

@ConfigurationProperties(prefix = "app.jwt")
public record JwtProperties(
      String secret,
      Duration accessTokenExpiry,
      Duration refreshTokenExpiry
) {
}
