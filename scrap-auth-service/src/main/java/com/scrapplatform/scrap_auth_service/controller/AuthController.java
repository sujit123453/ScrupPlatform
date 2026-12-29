package com.scrapplatform.scrap_auth_service.controller;

import com.scrapplatform.scrap_auth_service.dto.request.SendOtpRequest;
import com.scrapplatform.scrap_auth_service.dto.request.VerifyOtpRequest;
import com.scrapplatform.scrap_auth_service.dto.response.SendOtpResponse;
import com.scrapplatform.scrap_auth_service.dto.response.VerifyOtpResponse;
import com.scrapplatform.scrap_auth_service.exception.InvalidOtpException;
import com.scrapplatform.scrap_auth_service.service.otp.OtpDeliveryService;
import com.scrapplatform.scrap_auth_service.service.otp.OtpService;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {

    private final OtpService otpService;
    private final OtpDeliveryService otpDeliveryService;

    public AuthController(OtpService otpService,
                          OtpDeliveryService otpDeliveryService){
        this.otpDeliveryService = otpDeliveryService;
        this.otpService = otpService;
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
        boolean verified = otpService.verifyOtp(
                request.mobileNumber(),
                request.otp()
        );
        if(!verified){
            throw new InvalidOtpException("Invalid  or expired otp.");
        }
        return ResponseEntity.ok(
                new VerifyOtpResponse("OTP verified successfully.")
        );
    }
}
