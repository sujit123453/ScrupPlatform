package com.scrapplatform.scrap_auth_service.config;

import java.security.SecureRandom;
import java.util.Base64;

public class JwtSecretGenerator {

    public static void main(String[] args) {

        byte[] secret = new byte[32];

        new SecureRandom().nextBytes(secret);

        String encodedSecret = Base64.getUrlEncoder()
                .withoutPadding()
                .encodeToString(secret);

        System.out.println("Generated JWT Secret:");
        System.out.println(encodedSecret);
    }
}