package com.webauthn.poc.controller;

import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.Resource;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

@Controller
public class FaviconController {

	@GetMapping(value = { "/favicon.ico", "/favicon.png" })
	public ResponseEntity<Resource> favicon() {
		Resource img = new ClassPathResource("static/favicon.png");
		return ResponseEntity.ok().contentType(MediaType.IMAGE_PNG).body(img);

	}
}
