package com.scrapplatform.scrap_auth_service.controller;

import com.scrapplatform.scrap_auth_service.dto.request.RefreshTokenRequest;
import com.scrapplatform.scrap_auth_service.dto.request.SendOtpRequest;
import com.scrapplatform.scrap_auth_service.dto.request.VerifyOtpRequest;
import com.scrapplatform.scrap_auth_service.dto.response.LogOutResponse;
import com.scrapplatform.scrap_auth_service.dto.response.RefreshTokenResponse;
import com.scrapplatform.scrap_auth_service.dto.response.SendOtpResponse;
import com.scrapplatform.scrap_auth_service.dto.response.VerifyOtpResponse;
import com.scrapplatform.scrap_auth_service.service.AuthService;
import com.scrapplatform.scrap_auth_service.service.otp.OtpDeliveryService;
import com.scrapplatform.scrap_auth_service.service.otp.OtpService;
import jakarta.validation.Valid;
import org.springframework.boot.data.redis.autoconfigure.DataRedisProperties;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.net.Authenticator;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {

    private final OtpService otpService;
    private final OtpDeliveryService otpDeliveryService;
    private final AuthService authService;

    public AuthController(OtpService otpService,
                          OtpDeliveryService otpDeliveryService,
                          AuthService authService){
        this.otpDeliveryService = otpDeliveryService;
        this.otpService = otpService;
        this.authService = authService;
    }

    @PostMapping("/send-otp")
    public ResponseEntity<SendOtpResponse> sendOtp(
            @Valid @RequestBody SendOtpRequest request
            ){
        String otp = otpService.generateAndStoreOtp(request.mobileNumber());

        otpDeliveryService.sendOtp(request.mobileNumber(),otp);

        SendOtpResponse response = new SendOtpResponse(
                "Otp sent successfully."
        );

        return ResponseEntity
                .status(HttpStatus.ACCEPTED)
                .body(response);
    }

    @PostMapping("/verify-otp")
    public ResponseEntity<VerifyOtpResponse> verifyOtp(@Valid
                                                       @RequestBody VerifyOtpRequest request){
       AuthService.VerifyOtpResult result =
               authService.verifyOtpAndAuthenticate(
                       request.mobileNumber(),
                       request.otp()
               );

       VerifyOtpResponse response = new VerifyOtpResponse(
               result.userId(),
               result.role(),
               result.accessToken(),
               result.refreshToken(),
               "Bearer",
               result.expiresIn()
       );
       return ResponseEntity.ok(response);
    }

    @PostMapping("/refresh-token")
    public ResponseEntity<RefreshTokenResponse> refreshToken(
            @Valid @RequestBody RefreshTokenRequest request
            ){
        AuthService.VerifyOtpResult result =
                authService.refreshAccessToken(request.refreshToken());

        RefreshTokenResponse response = new RefreshTokenResponse(
                result.userId(),
                result.role(),
                result.accessToken(),
                result.refreshToken(),
                "Bearer",
                result.expiresIn()
        );
        return ResponseEntity.ok(response);
    }

    @PostMapping("/logout")
    public ResponseEntity<LogOutResponse> logout(
            @Valid @RequestBody RefreshTokenRequest request
    ){
        authService.logout(request.refreshToken());

        return ResponseEntity.ok(
                new LogOutResponse("Logged out successfully.")
        );
    }

    @GetMapping("/me")
    public ResponseEntity<AuthService.MeResponse> getCurrentUser(
            Authentication authentication
    ){
        UUID userId = (UUID) authentication.getPrincipal();
        return ResponseEntity.ok(
                authService.getCurrentUser(userId)
        );
    }
}
