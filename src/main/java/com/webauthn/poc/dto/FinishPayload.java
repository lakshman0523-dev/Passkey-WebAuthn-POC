package com.webauthn.poc.dto;

public record FinishPayload(PublicKeyPayload publicKey) {

	public record PublicKeyPayload(CredentialJson credential, String label, String userId) {}
}
