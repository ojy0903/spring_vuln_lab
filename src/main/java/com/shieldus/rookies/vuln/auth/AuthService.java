package com.shieldus.rookies.vuln.auth;

import com.shieldus.rookies.common.entity.User;
import com.shieldus.rookies.common.entity.enums.UserRole;
import com.shieldus.rookies.common.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Profile("local")
@Service
@RequiredArgsConstructor
public class AuthService {

    private final UserRepository userRepository;

    @Transactional
    public void signup(String username, String password, String nickname, String email) {
        // 아이디 중복 검사
        if (userRepository.existsByUsername(username)) {
            throw new IllegalArgumentException("이미 사용 중인 아이디입니다.");
        }

        // 취약점 1: 비밀번호를 해시하지 않고 평문 그대로 저장
        User user = User.builder()
                .username(username)
                .password(password)
                .nickname(nickname)
                .email(email)
                .role(UserRole.USER)
                .coin(1000)
                .build();

        userRepository.save(user);
    }

    @Transactional(readOnly = true)
    public LoginUser login(String username, String password) {
        // 취약점 2: 실패 원인별로 다른 메시지를 던짐 (아이디 없음 / 비밀번호 틀림)
        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new IllegalArgumentException("존재하지 않는 회원 ID 입니다"));

        // 취약점 1: 평문끼리 그대로 비교
        if (!user.getPassword().equals(password)) {
            throw new IllegalArgumentException("비밀번호가 틀렸습니다.");
        }

        return LoginUser.from(user);
    }
}
