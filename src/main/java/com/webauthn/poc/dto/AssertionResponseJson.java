package com.webauthn.poc.dto;

public record AssertionResponseJson(String clientDataJSON, String authenticatorData, String signature,
		String userHandle) {

}
