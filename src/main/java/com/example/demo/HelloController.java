package com.example.demo;

import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.web.bind.annotation.*;

import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.Map;

@RestController
public class HelloController {

    @GetMapping("/api/hello")
    public Map<String, Object> hello(@RequestParam(defaultValue = "World") String name,
                                      @AuthenticationPrincipal OAuth2User user) {
        Map<String, Object> result = new HashMap<>();
        result.put("message", "Hello, " + name + "!");
        result.put("timestamp", LocalDateTime.now().toString());
        if (user != null) {
            result.put("user", user.getAttribute("nickname"));
        }
        return result;
    }

    @GetMapping("/api/ping")
    public Map<String, String> ping() {
        return Map.of("status", "pong");
    }

    @GetMapping("/api/info")
    public Map<String, Object> info() {
        return Map.of(
            "app", "demo",
            "version", "0.0.1-SNAPSHOT",
            "java", System.getProperty("java.version"),
            "time", LocalDateTime.now().toString()
        );
    }

    @GetMapping("/user/me")
    public Map<String, Object> currentUser(@AuthenticationPrincipal OAuth2User user) {
        if (user == null) {
            return Map.of("authenticated", false);
        }
        Map<String, Object> result = new HashMap<>();
        result.put("authenticated", true);
        result.put("nickname", user.getAttribute("nickname"));
        result.put("openid", user.getAttribute("openid"));
        result.put("headimgurl", user.getAttribute("headimgurl"));
        result.put("attributes", user.getAttributes());
        return result;
    }
}
