package com.webauthn.poc.Passkey_WebAuthn_POC;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.persistence.autoconfigure.EntityScan;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.ComponentScan;
import org.springframework.data.jpa.repository.config.EnableJpaRepositories;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;

@SpringBootApplication
@ComponentScan(basePackages = "com.webauthn")
@EnableJpaRepositories(basePackages = "com.webauthn")
@EntityScan(basePackages = "com.webauthn")
public class PasskeyWebAuthnPocApplication {

	public static void main(String[] args) {
		SpringApplication.run(PasskeyWebAuthnPocApplication.class, args);
	}
	
	@Bean
	PasswordEncoder passwordEncoder() {
		return new BCryptPasswordEncoder();
	}
	
	@Bean
	UserDetailsService inMemoryUsers(PasswordEncoder encoder) {
		UserDetails admin = User.withUsername("Lakshman").password(encoder.encode("12345")).roles("ADMIN").build();
		UserDetails user = User.withUsername("Sadish").password(encoder.encode("12345")).roles("ADMIN").build();
		return new InMemoryUserDetailsManager(admin, user);
	}

}
