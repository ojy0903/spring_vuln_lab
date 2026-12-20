package com.shieldus.rookies.vuln.access;

import com.shieldus.rookies.common.dtos.UserResponse;
import com.shieldus.rookies.common.entity.User;
import com.shieldus.rookies.common.entity.enums.UserRole;
import com.shieldus.rookies.common.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Profile("local")
@Service
@RequiredArgsConstructor
public class AccessAdminService {

    private final UserRepository userRepository;

    @Transactional(readOnly = true)
    public List<UserResponse> findAllUsers() {
        return userRepository.findAll().stream()
                .map(UserResponse::from)
                .toList();
    }

    // 취약점 3: 요청한 사람이 ADMIN인지 여부 확인 X, 일반 회원이 자기 자신을 ADMIN으로 승격 가능
    @Transactional
    public void changeRole(Long userId, UserRole role) {
        User user = userRepository.findById(userId).orElseThrow();
        user.changeRole(role);
    }
}
