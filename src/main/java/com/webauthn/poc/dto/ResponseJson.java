package com.webauthn.poc.dto;

import java.util.List;

public record ResponseJson(String clientDataJSON, String attestationObject, List<String> transports) {

}
