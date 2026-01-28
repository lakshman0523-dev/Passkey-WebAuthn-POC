package com.webauthn.poc.service;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

import org.springframework.stereotype.Service;

import com.webauthn.poc.dto.RegistrationSession;


@Service
public class RegistrationSessionService {

	private final Map<String, RegistrationSession> store = new ConcurrentHashMap<>();

	public RegistrationSession create(String userId) {
		String token = UUID.randomUUID().toString();
		Instant expiresAt = Instant.now().plus(Duration.ofMinutes(5));
		RegistrationSession s = new RegistrationSession(token, userId, expiresAt);
		store.put(token, s);
		return s;
	}

	public Optional<RegistrationSession> validate(String token) {
		RegistrationSession s = store.get(token);
		if (s == null || Instant.now().isAfter(s.expiresAt())) {
			store.remove(token);
			return Optional.empty();
		}
		return Optional.of(s);
	}

}
