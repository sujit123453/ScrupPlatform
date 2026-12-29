package com.scrapplatform.scrap_auth_service.service.otp;


import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Service;

@Service
@ConditionalOnProperty(
        prefix = "app.otp.delivery",
        name = "mode",
        havingValue = "log"
)
public class DevOtpDeliveryService implements OtpDeliveryService {
    private static final Logger log =
             LoggerFactory.getLogger(DevOtpDeliveryService.class);
    @Override
    public void sendOtp(String mobileNumber, String otp) {
        log.info("Development OTP for mobile number {} is {}",
                mobileNumber, otp);
    }
}
