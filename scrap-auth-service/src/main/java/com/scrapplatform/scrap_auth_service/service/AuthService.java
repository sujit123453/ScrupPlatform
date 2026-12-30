package com.scrapplatform.scrap_auth_service.service;

import com.scrapplatform.scrap_auth_service.config.JwtProperties;
import com.scrapplatform.scrap_auth_service.entity.User;
import com.scrapplatform.scrap_auth_service.enums.AccountStatus;
import com.scrapplatform.scrap_auth_service.enums.Role;
import com.scrapplatform.scrap_auth_service.repository.UserRepository;
import com.scrapplatform.scrap_auth_service.service.jwt.JwtService;
import com.scrapplatform.scrap_auth_service.service.jwt.RefreshTokenService;
import com.scrapplatform.scrap_auth_service.service.otp.OtpService;
import jakarta.transaction.Transactional;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import java.util.UUID;

@Service
public class AuthService {
    private final OtpService otpService;
    private final JwtProperties jwtProperties;
    private final UserRepository userRepository;
    private final JwtService jwtService;
    private final RefreshTokenService refreshTokenService;

    public AuthService(OtpService otpService, JwtProperties jwtProperties,
                       UserRepository userRepository, JwtService jwtService,
                       RefreshTokenService refreshTokenService){
        this.jwtProperties = jwtProperties;
        this.jwtService = jwtService;
        this.otpService = otpService;
        this.refreshTokenService = refreshTokenService;
        this.userRepository = userRepository;
    }

    @Transactional
    public VerifyOtpResult verifyOtpAndAuthenticate(String mobileNumber, String otp){
        //verify OTP using Redis
        boolean verified = otpService.verifyOtp(mobileNumber, otp);

        if(!verified){
            throw new ResponseStatusException(
                    HttpStatus.UNAUTHORIZED,
                    "Invalid or expired OTP"
            );
        }

        //Find an existing user or create a new customer
        User user = userRepository.findByMobileNumber(mobileNumber)
                .orElseGet(()-> createCustomer(mobileNumber));

        //check account status
        if(user.getAccountStatus() != AccountStatus.ACTIVE){
            throw new ResponseStatusException(
                    HttpStatus.FORBIDDEN,
                    "Your account is not active, Please contact support team"
            );
        }

        //Mark mobile number as verified
        if(!user.isMobileVerified()){
            user.setMobileVerified(true);
            userRepository.save(user);
        }
        //Generate JWT access token
        String accessToken  = jwtService.generateAccessToken(
                user.getId(),
                user.getRole().name()
        );
        //Generate and store refresh token
        String refreshToken = refreshTokenService.generateRefreshToken(user);

        //return authenticate result
        return new VerifyOtpResult(
                user.getId().toString(),
                user.getRole().name(),
                accessToken,
                refreshToken,
                jwtProperties.accessTokenExpiry().toSeconds()
        );
    }

    @Transactional
    public VerifyOtpResult refreshAccessToken(String rawRefreshToken){
        RefreshTokenService.RotationResult result =
                refreshTokenService.rotateRefreshToken(rawRefreshToken);

        User user = result.user();

        if(user.getAccountStatus() != AccountStatus.ACTIVE){
            throw new ResponseStatusException(
                    HttpStatus.FORBIDDEN,
                    "User account is not active"
            );
        }

        String accessToken = jwtService.generateAccessToken(
                user.getId(),
                user.getRole().name()
        );
        return new VerifyOtpResult(
                user.getId().toString(),
                user.getRole().name(),
                accessToken,
                result.refreshToken(),
                jwtProperties.accessTokenExpiry().toSeconds()
        );
    }

    @Transactional
    public void logout(String refreshToken){
        refreshTokenService.revokeRefreshToken(refreshToken);
    }

    @Transactional
    public MeResponse getCurrentUser(UUID userId){
        User user = userRepository.findById(userId)
                .orElseThrow(()-> new ResponseStatusException(
                        HttpStatus.NOT_FOUND,
                        "User not found"
                ));

        if(user.getAccountStatus() != AccountStatus.ACTIVE){
            throw new ResponseStatusException(
                    HttpStatus.FORBIDDEN,
                    "User account is not active"
            );
        }
        return new MeResponse(
                user.getId().toString(),
                user.getMobileNumber(),
                user.getRole().name(),
                user.getAccountStatus().name(),
                user.isMobileVerified()
        );
    }

    public record MeResponse(
            String userId,
            String mobileNumber,
            String role,
            String accountStatus,
            boolean mobileVerified
    ) {}

    private User createCustomer(String mobileNumber){
        User user = new User();
        user.setMobileNumber(mobileNumber);
        user.setRole(Role.CUSTOMER);
        user.setMobileVerified(true);
        user.setAccountStatus(AccountStatus.ACTIVE);

        return userRepository.save(user);
    }

    public record VerifyOtpResult(
            String userId,
            String role,
            String accessToken,
            String refreshToken,
            long expiresIn
    ){}
}
