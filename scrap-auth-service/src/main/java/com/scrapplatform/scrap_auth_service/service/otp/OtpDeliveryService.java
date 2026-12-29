package com.scrapplatform.scrap_auth_service.service.otp;

import org.springframework.stereotype.Service;


public interface OtpDeliveryService {
    void sendOtp(String mobileNumber, String otp);
}
