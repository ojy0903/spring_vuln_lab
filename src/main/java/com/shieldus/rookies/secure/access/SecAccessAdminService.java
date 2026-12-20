package com.shieldus.rookies.secure.access;

import com.shieldus.rookies.common.dtos.UserResponse;
import com.shieldus.rookies.common.entity.User;
import com.shieldus.rookies.common.entity.enums.UserRole;
import com.shieldus.rookies.common.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Service
@RequiredArgsConstructor
// 패치: 클래스 내부 모든 메서드를 ADMIN만 실행 가능하도록 제한
@PreAuthorize("hasRole('ADMIN')")
public class SecAccessAdminService {

    private final UserRepository userRepository;

    @Transactional(readOnly = true)
    public List<UserResponse> findAllUsers() {
        return userRepository.findAll().stream()
                .map(UserResponse::from)
                .toList();
    }

    @Transactional
    public void changeRole(Long userId, UserRole role) {
        User user = userRepository.findById(userId).orElseThrow();
        user.changeRole(role);
    }
}