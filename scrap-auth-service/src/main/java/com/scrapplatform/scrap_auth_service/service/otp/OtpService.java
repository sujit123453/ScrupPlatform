package com.scrapplatform.scrap_auth_service.service.otp;

import com.scrapplatform.scrap_auth_service.config.OtpProperties;
import com.scrapplatform.scrap_auth_service.exception.OtpCooldownException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Locale;

@Service
public class OtpService {
    private static final String OTP_PREFIX = "scrap:auth:otp";
    private static final String COOLDOWN_PREFIX = "scrap:auth:otp:cooldown";

    private final StringRedisTemplate redisTemplate;
    private final OtpProperties otpProperties;
    private final SecureRandom secureRandom = new SecureRandom();

    public OtpService(StringRedisTemplate redisTemplate,
                      OtpProperties otpProperties){
        this.redisTemplate = redisTemplate;
        this.otpProperties = otpProperties;
    }

    public String generateAndStoreOtp(String mobileNumber){
        String normalizedMobile = normalizeMobile(mobileNumber);

        String otpKey = OTP_PREFIX + normalizedMobile;
        String cooldownKey = COOLDOWN_PREFIX + normalizedMobile;

        Boolean cooldownCreated  = redisTemplate.opsForValue()
                .setIfAbsent(
                        cooldownKey,
                        "1",
                        otpProperties.resendCooldown()
                );
        if(!Boolean.TRUE.equals(cooldownCreated)){
            throw new OtpCooldownException(
                    "Please wait 30 seconds before requesting another OTP."
            );
        }

        String otp = generateOtp();
        redisTemplate.opsForValue().set(
                otpKey,
                otp,
                otpProperties.expiry()
        );
        return otp;
    }

    public boolean verifyOtp(String mobileNumber, String submittedOtp){
        String normalizedMobile = normalizeMobile(mobileNumber);
        String otpKey = OTP_PREFIX + normalizedMobile;
        String storedOtp = redisTemplate.opsForValue().get(otpKey);

        if(storedOtp == null || submittedOtp == null){
            return false;
        }

        boolean matches = MessageDigest.isEqual(
                storedOtp.getBytes(StandardCharsets.UTF_8),
                submittedOtp.getBytes(StandardCharsets.UTF_8)
        );

        if(matches){
            redisTemplate.delete(otpKey);
        }
        return matches;
    }

    public String generateOtp(){
        int otpNumber = secureRandom.nextInt(
                (int) Math.pow(10,otpProperties.length())
        );
        return String.format(
                Locale.ROOT,
                "%0" + otpProperties.length() + "d",
                otpNumber
        );
    }

    private String normalizeMobile(String mobileNumber){
        if(mobileNumber == null || !mobileNumber.matches("\\d{10}")){
            throw new IllegalArgumentException(
                    "Enter a valid 10 digit mobile number."
            );
        }
        return mobileNumber;
    }
}
