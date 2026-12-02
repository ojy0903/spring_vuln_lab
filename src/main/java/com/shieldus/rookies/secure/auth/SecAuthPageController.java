package com.shieldus.rookies.secure.auth;

import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.validation.BindingResult;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;

@Controller
@RequiredArgsConstructor
@RequestMapping("/secure/auth")
public class SecAuthPageController {

    private final SecAuthService authService;

    @GetMapping("/signup")
    public String signupForm(Model model) {
        model.addAttribute("signupRequest", SignupRequest.empty());
        return "secure/auth-signup";
    }

    @PostMapping("/signup")
    public String signup(@Valid @ModelAttribute SignupRequest signupRequest, BindingResult bindingResult) {
        if (bindingResult.hasErrors()) {
            return "secure/auth-signup";
        }

        try {
            authService.signup(signupRequest);
        } catch (IllegalArgumentException e) {
            bindingResult.rejectValue("username", "duplicate", e.getMessage());
            return "secure/auth-signup";
        }

        return "redirect:/secure/auth/login";
    }

    @GetMapping("/login")
    public String loginForm() {
        return "secure/auth-login";
    }

    // POST /secure/auth/login - Spring Security 필터가 처리
    // POST /secure/auth/logout - Spring Security 필터가 처리

    @GetMapping("/me")
    public String me(Authentication authentication, Model model) {
        model.addAttribute("loginUser", authService.findMyInfo(authentication.getName()));
        return "secure/auth-me";
    }
}
