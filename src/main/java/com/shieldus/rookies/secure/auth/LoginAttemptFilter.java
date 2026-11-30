package com.shieldus.rookies.secure.auth;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

@RequiredArgsConstructor
public class LoginAttemptFilter extends OncePerRequestFilter {

    private final LoginAttemptService loginAttemptService;

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        // 로그인 처리 요청(POST /secure/auth/login)에만 적용
        return !("POST".equals(request.getMethod())
                && "/secure/auth/login".equals(request.getServletPath()));
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        if (loginAttemptService.isBlocked(request.getParameter("username"))) {
            // 잠긴 동안에는 비밀번호가 맞아도 인증 자체를 시도하지 않음
            response.sendRedirect(request.getContextPath() + "/secure/auth/login?locked");
            return;
        }
        chain.doFilter(request, response);
    }
}
