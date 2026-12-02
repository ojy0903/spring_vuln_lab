package com.shieldus.rookies.vuln.auth;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;

import java.util.Optional;

@Profile("local")
@Controller
@RequiredArgsConstructor
@RequestMapping("/vuln/auth")
public class AuthPageController {

    private final AuthService authService;
    private final LoginUserResolver loginUserResolver;

    @GetMapping("/signup")
    public String signupForm() {
        return "vuln/auth-signup";
    }

    @PostMapping("/signup")
    public String signup(@RequestParam String username, @RequestParam String password,
                         @RequestParam String nickname, @RequestParam String email, Model model) {
        // 취약점 3: 비밀번호 길이, 복잡도 검사 없음
        try {
            authService.signup(username, password, nickname, email);
        } catch (IllegalArgumentException e) {
            model.addAttribute("error", e.getMessage());
            return "vuln/auth-signup";
        }
        return "redirect:/vuln/auth/login";
    }

    @GetMapping("/login")
    public String loginForm() {
        return "vuln/auth-login";
    }

    @PostMapping("/login")
    public String login(@RequestParam String username,
                        @RequestParam String password,
                        HttpServletRequest request, Model model) {
        // 취약점 3: 실패 횟수를 세지 않음 -> 같은 아이디로 무제한 시도 가능
        LoginUser loginUser;
        try {
            loginUser = authService.login(username, password);
        } catch (IllegalArgumentException e) {
            model.addAttribute("error", e.getMessage());   // 취약점 2: 오류 메시지를 그대로 노출
            return "vuln/auth-login";
        }

        HttpSession session = request.getSession();
        session.setAttribute(LoginUser.SESSION_KEY, loginUser);
        return "redirect:/vuln/auth/me";
    }

    @GetMapping("/me")
    public String me(HttpServletRequest request, Model model) {
        Optional<LoginUser> loginUser = loginUserResolver.resolve(request);
        if (loginUser.isEmpty()) {
            return "redirect:/vuln/auth/login";
        }
        model.addAttribute("loginUser", loginUser.get());
        return "vuln/auth-me";
    }

    @PostMapping("/logout")
    public String logout(HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        if (session != null) {
            session.invalidate();
        }
        return "redirect:/vuln/auth/login";
    }

}
