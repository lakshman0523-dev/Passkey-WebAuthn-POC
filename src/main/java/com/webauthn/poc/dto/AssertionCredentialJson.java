package com.webauthn.poc.dto;

import java.util.Map;

public record AssertionCredentialJson(String id, String type, String rawId, AssertionResponseJson response,
		Map<String, Object> cleintExtensionResults, String authenticatorAttachment) {

}
