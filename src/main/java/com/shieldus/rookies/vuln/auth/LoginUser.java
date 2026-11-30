package com.shieldus.rookies.vuln.auth;

import com.shieldus.rookies.common.entity.User;
import com.shieldus.rookies.common.entity.enums.UserRole;

import java.io.Serializable;

public record LoginUser (
        Long id,
        String username,
        String nickname,
        UserRole role
) implements Serializable {
    public static final String SESSION_KEY = "loginUser";

    public static LoginUser from(User user) {
        return new LoginUser(user.getId(), user.getUsername(), user.getNickname(), user.getRole());
    }
}