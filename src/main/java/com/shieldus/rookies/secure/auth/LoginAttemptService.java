package com.shieldus.rookies.secure.auth;

import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class LoginAttemptService {

    private static final int MAX_FAILURES = 5;
    private static final Duration LOCK_DURATION = Duration.ofMinutes(5);

    // 실습용 메모리 저장소 (서버를 재시작하면 초기화). 운영에서는 Redis 등 TTL이 있는 저장소 사용
    private final Map<String, Attempt> attempts = new ConcurrentHashMap<>();

    public boolean isBlocked(String username) {
        Attempt attempt = attempts.get(key(username));
        return attempt != null && attempt.isLocked();
    }

    // 패치 3: 실패를 DB 사용자가 아니라 '입력한 아이디 문자열' 기준으로 셈
    //  -> 없는 아이디도 똑같이 잠기므로, 잠금 메시지로 가입 여부를 알아낼 수 없음
    public void loginFailed(String username) {
        attempts.compute(key(username), (k, prev) -> {
            int failures = (prev == null || prev.isLockExpired()) ? 1 : prev.failures() + 1;
            Instant lockedUntil = (failures >= MAX_FAILURES) ? Instant.now().plus(LOCK_DURATION) : null;
            return new Attempt(failures, lockedUntil);
        });
    }

    public void loginSucceeded(String username) {
        attempts.remove(key(username));
    }

    private String key(String username) {
        return (username == null) ? "" : username.trim().toLowerCase(Locale.ROOT);
    }

    private record Attempt(int failures, Instant lockedUntil) {
        boolean isLocked() {
            return lockedUntil != null && Instant.now().isBefore(lockedUntil);
        }

        boolean isLockExpired() {
            return lockedUntil != null && !Instant.now().isBefore(lockedUntil);
        }
    }
}
