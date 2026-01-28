package com.webauthn.poc.dto;

import java.time.Instant;
import java.util.List;
import java.util.Map;

public record LoginOptionsEnvelope(
        String challenge,
        String rpId,
        Long timeout,
        String userVerification,
        List<Map<String, Object>> allowCredentials,
        Map<String, Object> extensions,
        String qrUrl,
        String qrDataUrl,
        Instant expiresAt
) {}
