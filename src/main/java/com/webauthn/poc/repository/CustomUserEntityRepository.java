package com.webauthn.poc.repository;

import java.util.Base64;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import org.jspecify.annotations.Nullable;
import org.springframework.security.web.webauthn.api.Bytes;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.management.PublicKeyCredentialUserEntityRepository;
import org.springframework.stereotype.Repository;

@Repository
public class CustomUserEntityRepository implements PublicKeyCredentialUserEntityRepository {
	
	private final Map<String, PublicKeyCredentialUserEntity> usersByName = new ConcurrentHashMap<>();
	private final Map<Bytes, PublicKeyCredentialUserEntity> usersById = new ConcurrentHashMap<>();

	@Override
	public @Nullable PublicKeyCredentialUserEntity findById(Bytes id) {
	    return usersById.get(id);
	}

	@Override
	public @Nullable PublicKeyCredentialUserEntity findByUsername(String username) {
	    return usersByName.get(username);
	}

	@Override
	public void save(PublicKeyCredentialUserEntity userEntity) {
		System.out.println("Saving userEntity: " + Base64.getEncoder().encodeToString(userEntity.getId().getBytes()));
	    usersByName.put(userEntity.getName(), userEntity);
	    usersById.put(userEntity.getId(), userEntity);
	}

	@Override
	public void delete(Bytes id) {
	    PublicKeyCredentialUserEntity user = usersById.remove(id);
	    if (user != null) {
	        usersByName.remove(user.getName());
	    }
	}


}
