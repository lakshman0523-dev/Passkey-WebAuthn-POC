package com.webauthn.poc.dto;

import java.util.Map;

public record CredentialJson(String id, String type, String rawId, ResponseJson response,
		Map<String, Object> clientExtensionResults, String authenticatorAttachment) {

}
