package com.shieldus.rookies.common.config;

import com.shieldus.rookies.secure.auth.LoginAttemptFilter;
import com.shieldus.rookies.secure.auth.LoginAttemptService;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

@Configuration
@EnableWebSecurity
@EnableMethodSecurity   // access control 패치 : @PreAuthorize 사용
public class SecurityConfig {

    // vuln 실습용 : 기존 실습이 깨지지 않도록 전부 허용 + CSRF 끔
    // 프로필 격리는 각 vuln 컨트롤러의 @Profile("local")이 담당
    @Bean
    @Order(1)
    public SecurityFilterChain vulnChain(HttpSecurity http) throws Exception {
        http
                .securityMatcher("/vuln/**")
                .authorizeHttpRequests(auth -> auth.anyRequest().permitAll())
                .csrf(csrf -> csrf.disable());
        return http.build();
    }

    @Bean
    @Order(2)
    public SecurityFilterChain appChain(HttpSecurity http,
                                        LoginAttemptService loginAttemptService) throws Exception {
        http
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/", "/index.html", "/error").permitAll()
                        .requestMatchers("/secure/sqli/**", "/secure/xss/**", "/secure/ssti/**").permitAll()
                        .requestMatchers("/secure/auth/signup", "/secure/auth/login").permitAll()
                        // access control 패치: 관리자 기능은 URL 단위로 ADMIN만 접근 가능 조치
                        .requestMatchers("/secure/access/admin/**").hasRole("ADMIN")
                        .anyRequest().authenticated())

                // 패치 3: 잠긴 아이디는 인증 시도 전에 차단
                .addFilterBefore(new LoginAttemptFilter(loginAttemptService), UsernamePasswordAuthenticationFilter.class)

                .formLogin(form -> form
                        .loginPage("/secure/auth/login")            // GET: 컨트롤러가 화면을 그림
                        .loginProcessingUrl("/secure/auth/login")   // POST: Security 필터가 처리 (컨트롤러 없음)
                        .successHandler((request, response, authentication) -> {
                            loginAttemptService.loginSucceeded(authentication.getName());
                            response.sendRedirect(request.getContextPath() + "/secure/auth/me");
                        })
                        .failureHandler((request, response, exception) -> {
                            // 패치 2: 실패 원인과 상관없이 같은 메시지
                            String username = request.getParameter("username");
                            loginAttemptService.loginFailed(username);

                            // 패치 3: 이번 실패로 잠겼으면 바로 잠금 문구를 보여줌
                            String result = loginAttemptService.isBlocked(username) ? "locked" : "error";
                            response.sendRedirect(request.getContextPath() + "/secure/auth/login?" + result);
                        })
                        .permitAll())

                .logout(logout -> logout
                        .logoutUrl("/secure/auth/logout")     // POST + CSRF 토큰 필요
                        .logoutSuccessUrl("/secure/auth/login?logout")
                        .permitAll());

        return http.build();
    }

    // 패치 1: 비밀번호는 BCrypt 해시로 저장&비교
    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }
}