package com.webauthn.poc.dto;


public record LoginFinishPayload(PublicKeyPayload publicKey) {
	public record PublicKeyPayload(AssertionCredentialJson credential) {
		
	}
}
