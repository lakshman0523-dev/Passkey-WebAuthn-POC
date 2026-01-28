package com.webauthn.poc.dto;

import java.time.Instant;

public record LoginSession(
        String token,
        String userId,
        Instant expiresAt
) {}
