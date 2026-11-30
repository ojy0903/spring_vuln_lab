package com.shieldus.rookies.vuln.auth;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

import java.util.Optional;

@Profile("local")
@Component
public class LoginUserResolver {

    public Optional<LoginUser> resolve(HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        if (session != null && session.getAttribute(LoginUser.SESSION_KEY) instanceof LoginUser user) {
            return Optional.of(user);
        }
        return Optional.empty();
    }
}
