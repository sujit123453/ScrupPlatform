package com.scrapplatform.scrap_auth_service.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;

@ConfigurationProperties(prefix = "app.otp")
public record OtpProperties(
        int length,
        Duration expiry,
        Duration resendCooldown
) {
}
