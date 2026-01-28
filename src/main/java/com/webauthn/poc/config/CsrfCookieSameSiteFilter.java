package com.webauthn.poc.config;

import java.io.IOException;
import java.util.Collection;

import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

@Component
public class CsrfCookieSameSiteFilter extends OncePerRequestFilter {

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain chain)
            throws ServletException, IOException {

        chain.doFilter(request, response);

        Collection<String> headers = response.getHeaders("Set-Cookie");
        boolean first = true;
        for (String header : headers) {
            if (header.startsWith("XSRF-TOKEN=") && !header.contains("SameSite")) {
                String updated = header + "; SameSite=None; Secure";
                if (first) {
                    response.setHeader("Set-Cookie", updated);
                    first = false;
                } else {
                    response.addHeader("Set-Cookie", updated);
                }
            } else {
                if (first) {
                    response.setHeader("Set-Cookie", header);
                    first = false;
                } else {
                    response.addHeader("Set-Cookie", header);
                }
            }
        }
    }
}
