package com.example.demo.controller;

import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

@Controller
public class DashboardController {

    @GetMapping("/dashboard")
    public String dashboard(@AuthenticationPrincipal OAuth2User user, Model model) {
        if (user != null) {
            model.addAttribute("nickname", user.getAttribute("nickname"));
            model.addAttribute("headimgurl", user.getAttribute("headimgurl"));
            model.addAttribute("openid", user.getAttribute("openid"));
            model.addAttribute("attributes", user.getAttributes());
        }
        return "dashboard";
    }
}
