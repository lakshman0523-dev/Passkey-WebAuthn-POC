package com.webauthn.poc.controller;

import org.springframework.security.core.Authentication;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialUserEntity;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

@Controller
public class RootController {

	@GetMapping("/")
	public String showLandingPage(Model model, Authentication authentication) {
		model.addAttribute("message","Welcom to out Spring Boot App!");
		if (authentication != null && authentication.isAuthenticated()) {
		    Object principal = authentication.getPrincipal();
		    if (principal instanceof PublicKeyCredentialUserEntity userEntity) {
		        model.addAttribute("username", userEntity.getName()); // or getDisplayName()
		    } else if (principal instanceof org.springframework.security.core.userdetails.User springUser) {
		        model.addAttribute("username", springUser.getUsername());
		    } else {
		        // safest fallback: Authentication.getName() always returns the username
		        model.addAttribute("username", authentication.getName());
		    }
		}
		return "index";
	}
	
	@GetMapping("/login")
    public String login() {
        return "login";
    }

}
