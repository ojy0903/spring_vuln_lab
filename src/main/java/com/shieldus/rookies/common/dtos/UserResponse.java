package com.shieldus.rookies.common.dtos;

import com.shieldus.rookies.common.entity.User;
import com.shieldus.rookies.common.entity.enums.UserRole;

public record UserResponse(
        Long id,
        String username,
        String nickname,
        UserRole role
) {
    public static UserResponse from(User user) {
        return new UserResponse(user.getId(), user.getUsername(), user.getNickname(), user.getRole());
    }
}
