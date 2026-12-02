package com.shieldus.rookies.secure.auth;

import com.shieldus.rookies.common.entity.User;
import com.shieldus.rookies.common.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class SecUserDetailsService implements UserDetailsService {

    private final UserRepository userRepository;

    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        // 이 예외는 Security가 BadCredentialsException으로 바꿔서 '비밀번호 틀림'과 구분되지 않게 함
        // (없는 아이디여도 더미 해시 비교를 수행해 응답 시간도 비슷하게 맞춤)
        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new UsernameNotFoundException(username));

        // 엔티티 User와 이름이 같아서 Security의 User는 전체 경로로 사용
        return org.springframework.security.core.userdetails.User.withUsername(user.getUsername())
                .password(user.getPassword())
                .roles(user.getRole().name())
                .build();
    }
}
