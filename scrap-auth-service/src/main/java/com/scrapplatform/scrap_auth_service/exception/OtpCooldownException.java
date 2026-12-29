package com.scrapplatform.scrap_auth_service.exception;

public class OtpCooldownException extends RuntimeException{
    public OtpCooldownException(String message){
        super(message);
    }
}
