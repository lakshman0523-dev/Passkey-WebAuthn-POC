package com.webauthn.poc.service;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

import com.webauthn.poc.dto.LoginSession;

//@Service
public class LoginSessionService {

    private final Map<String, LoginSession> sessions = new ConcurrentHashMap<>();
    private final Duration sessionLifetime = Duration.ofMinutes(5);

    public LoginSession create(String userId) {
        String token = UUID.randomUUID().toString();
        Instant expiresAt = Instant.now().plus(sessionLifetime);

        LoginSession session = new LoginSession(token, userId, expiresAt);
        sessions.put(token, session);

        return session;
    }

    public Optional<LoginSession> get(String token) {
        var sess = sessions.get(token);
        if (sess == null || sess.expiresAt().isBefore(Instant.now())) {
            sessions.remove(token);
            return Optional.empty();
        }
        return Optional.of(sess);
    }

    public void remove(String token) {
        sessions.remove(token);
    }
}