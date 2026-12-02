package com.shieldus.rookies.secure.auth;

import com.shieldus.rookies.common.dtos.UserResponse;
import com.shieldus.rookies.common.entity.User;
import com.shieldus.rookies.common.entity.enums.UserRole;
import com.shieldus.rookies.common.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
public class SecAuthService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    @Transactional
    public void signup(SignupRequest request) {
        if (userRepository.existsByUsername(request.username())) {
            throw new IllegalArgumentException("이미 사용 중인 아이디입니다.");
        }
        User user = User.builder()
                .username(request.username())
                .password(passwordEncoder.encode(request.password()))   // 패치 : BCrypt 해시로 저장
                .nickname(request.nickname())
                .email(request.email())
                .role(UserRole.USER)
                .coin(1000)
                .build();
        userRepository.save(user);
    }

    @Transactional(readOnly = true)
    public UserResponse findMyInfo(String username) {
        return userRepository.findByUsername(username)
                .map(UserResponse::from)
                .orElseThrow();
    }
}
