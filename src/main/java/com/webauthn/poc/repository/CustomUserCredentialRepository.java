package com.webauthn.poc.repository;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Collectors;

import org.jspecify.annotations.Nullable;
import org.springframework.security.web.webauthn.api.Bytes;
import org.springframework.security.web.webauthn.api.CredentialRecord;
import org.springframework.security.web.webauthn.management.UserCredentialRepository;
import org.springframework.stereotype.Repository;

@Repository
public class CustomUserCredentialRepository implements UserCredentialRepository {

	private final List<CredentialRecord> records = new CopyOnWriteArrayList<>();

	@Override
	public void delete(Bytes credentialId) {
		records.removeIf(r -> r.getCredentialId().equals(credentialId));
	}

	@Override
	public void save(CredentialRecord credentialRecord) {
		records.add(credentialRecord);
	}

	@Override
	public @Nullable CredentialRecord findByCredentialId(Bytes credentialId) {
		return records.stream().filter(r -> r.getCredentialId().equals(credentialId)).findFirst().orElse(null);
	}

	@Override
	public List<CredentialRecord> findByUserId(Bytes userId) {
		return records.stream().filter(r -> r.getUserEntityUserId().equals(userId)).collect(Collectors.toList());
	}

}
