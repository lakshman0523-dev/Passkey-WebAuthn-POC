package com.webauthn.poc.controller;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.webauthn.api.AttestationConveyancePreference;
import org.springframework.security.web.webauthn.api.AuthenticatorAssertionResponse;
import org.springframework.security.web.webauthn.api.AuthenticatorAttachment;
import org.springframework.security.web.webauthn.api.AuthenticatorAttestationResponse;
import org.springframework.security.web.webauthn.api.AuthenticatorSelectionCriteria;
import org.springframework.security.web.webauthn.api.AuthenticatorTransport;
import org.springframework.security.web.webauthn.api.Bytes;
import org.springframework.security.web.webauthn.api.ImmutablePublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.api.PublicKeyCredential;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialCreationOptions;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialDescriptor;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialParameters;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialRequestOptions;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialRpEntity;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialType;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.api.ResidentKeyRequirement;
import org.springframework.security.web.webauthn.api.UserVerificationRequirement;
import org.springframework.security.web.webauthn.management.ImmutablePublicKeyCredentialCreationOptionsRequest;
import org.springframework.security.web.webauthn.management.ImmutablePublicKeyCredentialRequestOptionsRequest;
import org.springframework.security.web.webauthn.management.ImmutableRelyingPartyRegistrationRequest;
import org.springframework.security.web.webauthn.management.PublicKeyCredentialCreationOptionsRequest;
import org.springframework.security.web.webauthn.management.RelyingPartyAuthenticationRequest;
import org.springframework.security.web.webauthn.management.RelyingPartyPublicKey;
import org.springframework.security.web.webauthn.management.WebAuthnRelyingPartyOperations;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;

import com.webauthn.poc.dto.CredentialJson;
import com.webauthn.poc.dto.FinishPayload;
import com.webauthn.poc.dto.LoginFinishPayload;
import com.webauthn.poc.dto.RegisterOptionsEnvelope;
import com.webauthn.poc.dto.RegistrationSession;
import com.webauthn.poc.repository.CustomUserEntityRepository;
import com.webauthn.poc.service.QrService;
import com.webauthn.poc.service.RegistrationSessionService;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

@Controller
@RequestMapping("/api/webauthn")
public class WebAuthnController {

	private final WebAuthnRelyingPartyOperations webAuthnOperations;

	private final RegistrationSessionService registrationSessionService;

	private final QrService qrService;
	
	private final CustomUserEntityRepository customUserEntityRepository;

	public WebAuthnController(WebAuthnRelyingPartyOperations webAuthnOperations,
			RegistrationSessionService registrationSessionService, QrService qrService,
			CustomUserEntityRepository customUserEntityRepository) {
		this.webAuthnOperations = webAuthnOperations;
		this.registrationSessionService = registrationSessionService;
		this.qrService = qrService;
		this.customUserEntityRepository = customUserEntityRepository;
	}

	/*
	 * @GetMapping("/register/options") public
	 * ResponseEntity<RegisterOptionsEnvelope> getRegistrationOptions(Authentication
	 * authentication, HttpServletRequest request) {
	 * 
	 * // Wraps the current user’s authentication context into a request object. //
	 * This request will be passed to WebAuthn operations to generate credential //
	 * creation options PublicKeyCredentialCreationOptionsRequest optionsRequest =
	 * new ImmutablePublicKeyCredentialCreationOptionsRequest( authentication);
	 * 
	 * // Calls the WebAuthn library to generate a baseline set of options
	 * (challenge, // user info, etc.). // These are the raw
	 * PublicKeyCredentialCreationOptions needed for passkey // creation.
	 * PublicKeyCredentialCreationOptions base = this.webAuthnOperations
	 * .createPublicKeyCredentialCreationOptions(optionsRequest);
	 * 
	 * // PLATFORM → built-in device authenticator (e.g., TouchID, Windows Hello) //
	 * residentKey(REQUIRED) → credential must be stored on the authenticator (not
	 * // server-side only) // userVerification(REQUIRED) → user must verify
	 * (biometric/PIN). AuthenticatorSelectionCriteria selection =
	 * AuthenticatorSelectionCriteria.builder()
	 * .authenticatorAttachment(AuthenticatorAttachment.PLATFORM).residentKey(
	 * ResidentKeyRequirement.REQUIRED)
	 * .userVerification(UserVerificationRequirement.REQUIRED).build();
	 * 
	 * // Lists the algorithms the server accepts for credential creation // The
	 * authenticator will pick one supported algorithm.
	 * List<PublicKeyCredentialParameters> params =
	 * List.of(PublicKeyCredentialParameters.ES256,
	 * PublicKeyCredentialParameters.RS256, PublicKeyCredentialParameters.EdDSA);
	 * 
	 * // Defines the Relying Party (RP) — basically your application’s identity
	 * PublicKeyCredentialRpEntity rp =
	 * PublicKeyCredentialRpEntity.builder().name("Passkey WebAuthn POC")
	 * .id("destructible-aja-hyperscholastic.ngrok-free.dev").build();
	 * 
	 * // Build the final credential creation options
	 * PublicKeyCredentialCreationOptions options =
	 * PublicKeyCredentialCreationOptions.builder().rp(rp)
	 * .user(base.getUser()).challenge(base.getChallenge()).excludeCredentials(base.
	 * getExcludeCredentials())
	 * .extensions(base.getExtensions()).authenticatorSelection(selection).
	 * pubKeyCredParams(params) .attestation(AttestationConveyancePreference.NONE)
	 * .timeout(base.getTimeout() != null ? base.getTimeout() :
	 * Duration.ofMillis(300_000)).build();
	 * 
	 * // Store options in session
	 * request.getSession().setAttribute("webauthn_creation_options", options);
	 * String userId = authentication.getName();
	 * 
	 * // Create a registration session RegistrationSession sess =
	 * registrationSessionService.create(userId);
	 * 
	 * // Generate QR URL,that encodes the session token String qrUrl =
	 * String.format(
	 * "https://destructible-aja-hyperscholastic.ngrok-free.dev/api/webauthn/register/start?session=%s",
	 * sess.token());
	 * 
	 * // Generate QR code image String qrDataUrl = qrService.toDataUrlPng(qrUrl,
	 * 256);
	 * 
	 * // Wrap everything in an envelope RegisterOptionsEnvelope envelope = new
	 * RegisterOptionsEnvelope(options, qrUrl, qrDataUrl, sess.expiresAt());
	 * 
	 * return ResponseEntity.ok(envelope);
	 * 
	 * }
	 */

	@SuppressWarnings({ "unchecked", "rawtypes" })
	@PostMapping("/register/finish")
	public ResponseEntity<?> finishRegistration(@RequestBody FinishPayload body, HttpServletRequest request) {

		PublicKeyCredentialCreationOptions creationOptions = (PublicKeyCredentialCreationOptions) request.getSession()
				.getAttribute("webauthn_creation_options");

		if (creationOptions == null) {
			return ResponseEntity.badRequest().body("Missing creation options in session");
		}

		if (body == null || body.publicKey() == null || body.publicKey().credential() == null) {
			return ResponseEntity.badRequest().body("Invalid payload: expected { publickey: { credential, label } }");
		}

		CredentialJson c = body.publicKey().credential();

		AuthenticatorAttestationResponse attResponse = AuthenticatorAttestationResponse.builder()
				.clientDataJSON(Bytes.fromBase64(c.response().clientDataJSON()))
				.attestationObject(Bytes.fromBase64(c.response().attestationObject()))
				.transports(c.response().transports() == null ? List.of()
						: c.response().transports().stream().map(AuthenticatorTransport::valueOf).toList())
				.build();

		PublicKeyCredential pkc = PublicKeyCredential.<AuthenticatorAttestationResponse>builder().id(c.id())
				.type(PublicKeyCredentialType.PUBLIC_KEY).rawId(Bytes.fromBase64(c.rawId())).response(attResponse)
				.authenticatorAttachment(null).clientExtensionResults(null).build();

		String label = body.publicKey().label();

		RelyingPartyPublicKey publicKey = new RelyingPartyPublicKey(pkc, label);

		ImmutableRelyingPartyRegistrationRequest registrationRequest = new ImmutableRelyingPartyRegistrationRequest(
				creationOptions, publicKey);

		// CredentialRecord registerCredential =
		this.webAuthnOperations.registerCredential(registrationRequest);

		request.getSession().removeAttribute("webauthn_creation_options");

		return ResponseEntity.ok().build();

	}

	@GetMapping("/login/options")
	public ResponseEntity<?> loginOptions(HttpServletRequest request) {
		Authentication auth = SecurityContextHolder.getContext().getAuthentication();
		var optionsReq = new ImmutablePublicKeyCredentialRequestOptionsRequest(auth);
		PublicKeyCredentialRequestOptions options = this.webAuthnOperations.createCredentialRequestOptions(optionsReq);
		request.getSession().setAttribute("webauthn request options", options);

		Map<String, Object> json = Map.of("challenge", options.getChallenge().toBase64UrlString(), "rpId",
				options.getRpId(), "timeout", options.getTimeout() == null ? null : options.getTimeout().toMillis(),
				"userVerification",
				options.getUserVerification() == null ? null : options.getUserVerification().getValue(),
				"allowCredentials",
				options.getAllowCredentials() == null ? List.of()
						: options.getAllowCredentials().stream().map(this::descriptorToJson)
								.collect(Collectors.toList()),
				"extensions", options.getExtensions());

		return ResponseEntity.ok(json);
	}

	private Map<String, Object> descriptorToJson(PublicKeyCredentialDescriptor d) {
		return Map.of("type", d.getType() == null ? "public-key" : d.getType().getValue(), "id",
				d.getId().toBase64UrlString(), "transports",
				d.getTransports() == null ? List.of()
						: d.getTransports().stream().map(AuthenticatorTransport::getValue)
								.collect(Collectors.toList()));

	}

	@SuppressWarnings("unchecked")
	@PostMapping("/login/finish")
	public void loginFinish(@RequestBody LoginFinishPayload body, HttpServletRequest request,
			HttpServletResponse response) throws IOException {
		
		var requestOptions = (PublicKeyCredentialRequestOptions) request.getSession()
				.getAttribute("webauthn request options");

		/*
		 * if (requestOptions == null) { return
		 * ResponseEntity.badRequest().body("Missing login request options in session");
		 * } if (body == null || body.publicKey() == null ||
		 * body.publicKey().credential() == null) { return ResponseEntity.badRequest().
		 * body("Invalid payload: expected publickey: [credential]]"); }
		 */

		var c = body.publicKey().credential();

		// Build assertion response from base64url JSON
		var assertion = AuthenticatorAssertionResponse.builder()
				.clientDataJSON(Bytes.fromBase64(c.response().clientDataJSON()))
				.authenticatorData(Bytes.fromBase64(c.response().authenticatorData()))
				.signature(Bytes.fromBase64(c.response().signature()))
				.userHandle(c.response().userHandle() == null ? null : Bytes.fromBase64(c.response().userHandle()))
				.build();
		// Build PublicKeyCredential AuthenticatorAssertionResponse
		var pkc = PublicKeyCredential.<AuthenticatorAssertionResponse>builder().id(c.id())
				.type(PublicKeyCredentialType.PUBLIC_KEY).rawId(Bytes.fromBase64(c.rawId())).response(assertion)
				.clientExtensionResults(null).authenticatorAttachment(null).build();

		// verify assertion via RP operations
		var authRequest = new RelyingPartyAuthenticationRequest(requestOptions, pkc);
		PublicKeyCredentialUserEntity userEntity = this.webAuthnOperations.authenticate(authRequest);
		customUserEntityRepository.save(userEntity);

		// create an authenticated token (constructor with principal authorities)
		// var authorities = List.of(new SimpleGrantedAuthority("ROLE_USER"));
		List<GrantedAuthority> authorities = List.of(new SimpleGrantedAuthority("ROLE_USER")); // Example authority
		Authentication auth = new UsernamePasswordAuthenticationToken(userEntity, null, authorities);

		/// var auth = new WebAuthnAuthentication(userEntity, authorities);
		// auth.setAuthenticated(true);

		// SecurityContextHolder.getContext().setAuthentication(auth);

		SecurityContext context = SecurityContextHolder.createEmptyContext();
		context.setAuthentication(auth);

		// Persist context properly
		HttpSessionSecurityContextRepository repo = new HttpSessionSecurityContextRepository();
		repo.saveContext(context, request, response);

		// Cleanup
		request.getSession().removeAttribute("webauthn request options");

		// return ResponseEntity.ok().build();
		response.sendRedirect("/");

	}

	@GetMapping("/register/start")
	public String showLandingPage(@RequestParam("session") String sessionToken,
	                              HttpServletRequest request,
	                              Model model) {
	    RegistrationSession sess = registrationSessionService.validate(sessionToken)
	            .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Session invalid or expired"));

	    // Put only the string token into the model
	    model.addAttribute("sessionToken", sess.token());

	    // Optional CSP nonce
	    model.addAttribute("cspNonce", request.getAttribute("cspNonce"));

	    return "register_start";
	}

	@GetMapping("/register/options")
	public ResponseEntity<RegisterOptionsEnvelope> getRegistrationOptions(
	        @RequestParam(value = "session", required = false) String sessionToken,
	        Authentication authentication,
	        HttpServletRequest request) {

	    String userId;
	    PublicKeyCredentialCreationOptions options;

	    // --- Common setup ---
	    AuthenticatorSelectionCriteria selection = AuthenticatorSelectionCriteria.builder()
	            .authenticatorAttachment(AuthenticatorAttachment.PLATFORM)
	            .residentKey(ResidentKeyRequirement.REQUIRED)
	            .userVerification(UserVerificationRequirement.REQUIRED)
	            .build();

	    List<PublicKeyCredentialParameters> params = List.of(
	            PublicKeyCredentialParameters.ES256,
	            PublicKeyCredentialParameters.RS256,
	            PublicKeyCredentialParameters.EdDSA
	    );

	    PublicKeyCredentialRpEntity rp = PublicKeyCredentialRpEntity.builder()
	            .name("Passkey WebAuthn POC")
	            .id("destructible-aja-hyperscholastic.ngrok-free.dev")
	            .build();

	    // --- Flow 1: Logged-in user ---
	    if (authentication != null && authentication.isAuthenticated()) {
	        userId = authentication.getName();

	        PublicKeyCredentialCreationOptionsRequest optionsRequest =
	                new ImmutablePublicKeyCredentialCreationOptionsRequest(authentication);

	        PublicKeyCredentialCreationOptions base =
	                this.webAuthnOperations.createPublicKeyCredentialCreationOptions(optionsRequest);

	        options = PublicKeyCredentialCreationOptions.builder()
	                .rp(rp)
	                .user(base.getUser())
	                .challenge(base.getChallenge())
	                .excludeCredentials(base.getExcludeCredentials())
	                .extensions(base.getExtensions())
	                .authenticatorSelection(selection)
	                .pubKeyCredParams(params)
	                .attestation(AttestationConveyancePreference.NONE)
	                .timeout(base.getTimeout() != null ? base.getTimeout() : Duration.ofMillis(300_000))
	                .build();
	    }
	    // --- Flow 2: Cross-device QR ---
	    else if (sessionToken != null) {
	        RegistrationSession sess = registrationSessionService.validate(sessionToken)
	                .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Session invalid or expired"));

	        userId = sess.userId();

	        PublicKeyCredentialUserEntity userEntity = ImmutablePublicKeyCredentialUserEntity.builder()
	                .id(new Bytes(userId.getBytes(StandardCharsets.UTF_8))) // wrap in Bytes
	                .name(userId)
	                .displayName(userId)
	                .build();
	        
	        customUserEntityRepository.save(userEntity);

	        byte[] challengeBytes = new byte[32];
	        new SecureRandom().nextBytes(challengeBytes);

	        options = PublicKeyCredentialCreationOptions.builder()
	                .rp(rp)
	                .user(userEntity)
	                .challenge(new Bytes(challengeBytes)) // wrap in Bytes
	                .authenticatorSelection(selection)
	                .pubKeyCredParams(params)
	                .attestation(AttestationConveyancePreference.NONE)
	                .timeout(Duration.ofMillis(300_000))
	                .build();
	    } else {
	        throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "No authentication or session token provided");
	    }

	    // --- Common wrap-up ---
	    request.getSession().setAttribute("webauthn_creation_options", options);

	    RegistrationSession newSess = registrationSessionService.create(userId);

	    // Generate QR URL safely
	    String qrUrl = String.format(
	            "https://destructible-aja-hyperscholastic.ngrok-free.dev/api/webauthn/register/start?session=%s",
	            URLEncoder.encode(newSess.token(), StandardCharsets.UTF_8)
	    );

	    String qrDataUrl = qrService.toDataUrlPng(qrUrl, 256);

	    RegisterOptionsEnvelope envelope =
	            new RegisterOptionsEnvelope(options, qrUrl, qrDataUrl, newSess.expiresAt());

	    return ResponseEntity.ok(envelope);
	}

}
