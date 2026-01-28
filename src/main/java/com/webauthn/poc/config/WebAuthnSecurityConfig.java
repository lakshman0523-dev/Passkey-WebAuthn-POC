package com.webauthn.poc.config;

import java.time.Duration;
import java.util.List;
import java.util.Set;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.csrf.CsrfTokenRequestAttributeHandler;
import org.springframework.security.web.csrf.HttpSessionCsrfTokenRepository;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialRpEntity;
import org.springframework.security.web.webauthn.management.PublicKeyCredentialUserEntityRepository;
import org.springframework.security.web.webauthn.management.UserCredentialRepository;
import org.springframework.security.web.webauthn.management.WebAuthnRelyingPartyOperations;
import org.springframework.security.web.webauthn.management.Webauthn4JRelyingPartyOperations;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

@Configuration
@EnableWebSecurity
public class WebAuthnSecurityConfig {

	@Bean
	SecurityFilterChain securityFilterChain(HttpSecurity http,
	                                        CorsConfigurationSource corsConfigurationSource) throws Exception {

	    HttpSessionCsrfTokenRepository csrfRepo = new HttpSessionCsrfTokenRepository();
	    csrfRepo.setHeaderName("X-CSRF-TOKEN");

	    CsrfTokenRequestAttributeHandler csrfAttrHandler = new CsrfTokenRequestAttributeHandler();

	    http
	        .cors(cors -> cors.configurationSource(corsConfigurationSource))
	        .csrf(csrf -> csrf.csrfTokenRepository(csrfRepo).csrfTokenRequestHandler(csrfAttrHandler))
	        .headers(headers -> headers
	                .contentSecurityPolicy(csp -> csp
	                		 .policyDirectives("default-src 'self'; script-src 'self' https://cdnjs.cloudflare.com; img-src 'self' data:; style-src 'self' 'unsafe-inline'")))

	        .authorizeHttpRequests(auth -> auth
	            // Allow static assets and APIs
	            .requestMatchers("/js/**","/login","/logout","/favicon.ico", "/images/**", "/webjars/**").permitAll()
	            .requestMatchers(HttpMethod.GET, "/api/csrf-token").permitAll()
	            .requestMatchers(HttpMethod.GET, "/api/webauthn/register/options").permitAll()
	            .requestMatchers(HttpMethod.POST, "/api/webauthn/register/finish").permitAll()
	            .requestMatchers(HttpMethod.GET, "/api/webauthn/login/options").permitAll()
	            .requestMatchers(HttpMethod.POST, "/api/webauthn/login/finish").permitAll()
	            .requestMatchers(HttpMethod.GET, "/api/webauthn/register/start").permitAll()
	            .anyRequest().authenticated()
	        )
	        .formLogin(form -> form.loginPage("/login").permitAll()
	                .defaultSuccessUrl("/", true).permitAll())
	        .logout(logout -> logout
	                .logoutUrl("/logout")
	                .logoutSuccessUrl("/login?logout")
	                .permitAll()
	            )
	        .webAuthn(webAuthn -> webAuthn.rpId("destructible-aja-hyperscholastic.ngrok-free.dev").allowedOrigins("https://localhost:8080","https://destructible-aja-hyperscholastic.ngrok-free.dev"));

	    return http.build();
	}

	@Bean
	CorsConfigurationSource corsConfigurationSource() {
		CorsConfiguration config = new CorsConfiguration();

		// If you rely on cookies/session, allow credentials
		config.setAllowCredentials(true);

		// IMPORTANT: exact origins (scheme+host+port). Add your UI origin(s) here.
		// Include both 8080 (Spring Boot with SSL) and 3000 (front-end dev server), if
		// applicable.
		config.setAllowedOrigins(List.of("https://localhost:8080","https://destructible-aja-hyperscholastic.ngrok-free.dev"));

		// Methods and headers your app uses
		config.setAllowedMethods(List.of("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"));
		config.setAllowedHeaders(List.of("Content-Type", "X-CSRF-TOKEN", "Authorization"));
		config.setExposedHeaders(List.of("Set-Cookie"));
		config.setMaxAge(Duration.ofHours(1));

		UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
		source.registerCorsConfiguration("/**", config);
		return source;
	}

	// WebAuthn RP operations (adjust types to your WebAuthn library)
	@Bean
	WebAuthnRelyingPartyOperations webAuthnOperations(PublicKeyCredentialUserEntityRepository userEntities,
			UserCredentialRepository userCredentials) {
		PublicKeyCredentialRpEntity rpEntity = PublicKeyCredentialRpEntity.builder().name("Passkey WebAuthn POC")
				.id("destructible-aja-hyperscholastic.ngrok-free.dev").build();

		// Align with CORS and UI origins
		Set<String> allowedOrigins = Set.of("https://localhost:8080","https://destructible-aja-hyperscholastic.ngrok-free.dev");

		return new Webauthn4JRelyingPartyOperations(userEntities, userCredentials, rpEntity, allowedOrigins);
	}

	/*
	 * @Bean PublicKeyCredentialUserEntityRepository userEntityRepository() { return
	 * new CustomUserEntityRepository(); }
	 * 
	 * @Bean UserCredentialRepository userCredentialRepository() { return new
	 * CustomUserCredentialRepository(); }
	 */

}
