package com.scrapplatform.scrap_auth_service.dto.request;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;

public record VerifyOtpRequest(
        @NotBlank(message = "Mobile number is required")
        @Pattern(
                regexp = "^[0-9]{10}$",
                message = "Enter a valid 10 digit mobile number"
        )
        String mobileNumber,

        @NotBlank(message = "OTP is required")
                @Pattern(
                        regexp = "^[0-9]{6}$",
                        message = "OTP must contain exactly 6 digit"
                )
        String otp
) {}
