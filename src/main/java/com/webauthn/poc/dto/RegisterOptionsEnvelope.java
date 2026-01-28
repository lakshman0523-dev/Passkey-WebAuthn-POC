package com.webauthn.poc.dto;

import java.time.Instant;

import org.springframework.security.web.webauthn.api.PublicKeyCredentialCreationOptions;

public record RegisterOptionsEnvelope(
		PublicKeyCredentialCreationOptions options,
		String qrUrl,
		String qrDataUrl,
		Instant expiresAt
) {}
