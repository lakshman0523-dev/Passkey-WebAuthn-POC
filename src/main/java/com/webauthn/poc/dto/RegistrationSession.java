package com.webauthn.poc.dto;

import java.time.Instant;

public record RegistrationSession(String token, String userId, Instant expiresAt) {

}
