package com.shieldus.rookies.secure.auth;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record SignupRequest(
        @NotBlank(message = "아이디를 입력하세요.")
        @Size(max = 50, message = "아이디는 50자 이하여야 합니다.")
        String username,

        // 비밀번호 정책
        // 상한 64자 + ASCII만 허용
        @NotBlank(message = "비밀번호를 입력하세요.")
        @Pattern(regexp = "^(?=.*[A-Za-z])(?=.*\\d)(?=.*[^A-Za-z\\d])[\\x21-\\x7E]{8,64}$",
                message = "비밀번호는 8~64자이며 영문·숫자·특수문자를 모두 포함해야 합니다.")
        String password,

        @NotBlank(message = "닉네임을 입력하세요.")
        @Size(max = 30, message = "닉네임은 30자 이하여야 합니다.")
        String nickname,

        @NotBlank(message = "이메일을 입력하세요.")
        @Email(message = "이메일 형식이 아닙니다.")
        @Size(max = 100, message = "이메일은 100자 이하여야 합니다.")
        String email
) {
    // 회원가입 폼을 처음 띄울 때 th:object에 넘길 빈 객체
    public static SignupRequest empty() {
        return new SignupRequest(null, null, null, null);
    }
}
