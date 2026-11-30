# 인증 실패 (Authentication Failures)

## 0. 개념 정리

**인증(Authentication)**은 "지금 요청한 사람이 정말 그 계정의 주인인가"를 확인하는 과정이다. 아이디·비밀번호 로그인에서 공격자의 목표는 두 가지다. **비밀번호를 모르는 채로 남의 계정에 로그인하는 것**, 또는 **비밀번호 자체를 손에 넣는 것**.

핵심 원인은 **비밀번호를 안전하게 저장하지 않고, 추측을 막는 장치도 두지 않는 것**이다.
이번 구현에선 세 가지 취약점으로 구성 되어있다.

1. **사용자 열거**: 어떤 아이디가 실제로 가입되어 있는지 알아낼 수 있다.
2. **무차별 대입**: 알아낸 아이디에 비밀번호를 계속해서 대입하여 유추한다.
3. **평문 저장**: DB가 유출되면 모든 비밀번호가 평문으로 노출된다.

주요 유형:
- **사용자 열거(User Enumeration)**: 로그인 실패 메시지, 응답 코드, 응답 시간 차이로 아이디 존재 여부를 알아낸다.
- **무차별 대입(Brute Force)**: 한 아이디에 비밀번호를 반복해서 대입한다. 여러 아이디에 흔한 비밀번호 하나씩을 돌리는 **패스워드 스프레잉**, 다른 곳에서 유출된 아이디·비밀번호 쌍을 그대로 넣어 보는 **크리덴셜 스터핑**도 같은 계열이다.
- **평문·약한 해시 저장**: 비밀번호를 원문 그대로, 또는 솔트 없는 빠른 해시(MD5, SHA-256 단독)로 저장한다.

영향: 계정 탈취, 비밀번호를 재사용하는 다른 서비스로의 연쇄 피해, 관리자 계정 탈취 시 서비스 전체 장악

OWASP Top 10에서는 **A07:2025 – Authentication Failures**에 해당한다. 평문 저장은 **A04:2025 – Cryptographic Failures**와도 연결된다.

---

## 1. 취약 코드 + 취약한 이유

### 대상 기능
**회원가입**(`/vuln/auth/signup`)과 **로그인**(`/vuln/auth/login`). Spring Security 없이 컨트롤러와 `HttpSession`으로 로그인을 직접 구현했다.

### 취약 코드
`vuln/auth/AuthService.java`: 가입할 때 비밀번호를 원문으로 저장하고, 로그인할 때 실패 원인별로 다른 메시지를 던진다.

```java
@Transactional
public void signup(String username, String password, String nickname, String email) {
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
```

`vuln/auth/AuthPageController.java`: 비밀번호 정책 없이 가입이 무조건 통과하고, 실패 메시지를 그대로 화면에 넘긴다. 실패 횟수는 어디에도 기록하지 않는다.

```java
@PostMapping("/signup")
public String signup(@RequestParam String username, @RequestParam String password,
                     @RequestParam String nickname, @RequestParam String email, Model model) {
    // 취약점 3: 비밀번호 길이, 복잡도 검사 없음
    try {
        authService.signup(username, password, nickname, email);
    } catch (IllegalArgumentException e) {
        model.addAttribute("error", e.getMessage());
        return "vuln/auth-signup";
    }
    return "redirect:/vuln/auth/login";
}

@PostMapping("/login")
public String login(@RequestParam String username,
                    @RequestParam String password,
                    HttpServletRequest request, Model model) {
    // 취약점 3: 실패 횟수를 세지 않음 -> 같은 아이디로 무제한 시도 가능
    LoginUser loginUser;
    try {
        loginUser = authService.login(username, password);
    } catch (IllegalArgumentException e) {
        model.addAttribute("error", e.getMessage());   // 취약점 2: 오류 메시지를 그대로 노출
        return "vuln/auth-login";
    }

    HttpSession session = request.getSession();
    session.setAttribute(LoginUser.SESSION_KEY, loginUser);
    return "redirect:/vuln/auth/me";
}
```

`templates/vuln/auth-login.html`: 서비스가 구분한 메시지를 그대로 출력한다.

```html
<p class="error" th:if="${error != null}" th:text="${error}"></p>
```

### 왜 취약한가
- **취약점 1 (평문 저장)**: 비밀번호를 원문으로 저장하고 `String.equals`로 비교한다. 로그인 검증에는 "맞는지 여부"만 필요한데 원문을 보관하고 있다. 그래서 DB 관리자, 백업 파일, SQL Injection 등 **어떤 경로로든 `users` 테이블이 노출되면 모든 비밀번호가 즉시 노출**된다.
- **취약점 2 (사용자 열거)**: 실패 원인을 "아이디 없음"과 "비밀번호 틀림"으로 나눠 사용자에게 그대로 보여준다. 비밀번호를 몰라도 **응답 문구만 보고 아이디의 가입 여부를 판별**할 수 있다.
- **취약점 3 (무제한 시도 + 약한 비밀번호)**: 실패해도 기록, 잠금, 지연이 없어서 같은 아이디로 몇 번이든 다시 시도할 수 있다. 가입 단계에 비밀번호 정책도 없어 `1`, `1234` 같은 비밀번호가 그대로 허용되므로 대입 공격이 쉽게 성공할 수 있다.

---

## 2. 공격 재현

먼저 취약 회원가입으로 실습용 계정을 만든다 (예: 아이디 `victim`, 비밀번호 `1234`).
로그인 폼은 `POST /vuln/auth/login`(파라미터 `username`, `password`)으로 동작한다.

### (A) 사용자 열거: 실패 문구 비교

없는 아이디:
```
POST /vuln/auth/login
username=nobody&password=x
```
- 화면: `존재하지 않는 회원 ID 입니다`

있는 아이디:
```
POST /vuln/auth/login
username=victim&password=x
```
- 화면: `비밀번호가 틀렸습니다.`

비밀번호를 몰라도 두 문구의 차이로 `victim`이 가입된 아이디임을 알 수 있다. 이를 통해 **실제 가입된 아이디만 구분이 가능하다.**

### (B) 무차별 대입: 같은 아이디에 비밀번호 반복 대입

(A)에서 찾은 아이디에 흔한 비밀번호를 차례로 넣는다.

```
(id 가 victim 인 회원의 비밀번호가 1234 라면,)
POST /vuln/auth/login  username=victim&password=0000   → 200, "비밀번호가 틀렸습니다."
POST /vuln/auth/login  username=victim&password=1111   → 200, "비밀번호가 틀렸습니다."
POST /vuln/auth/login  username=victim&password=qwer   → 200, "비밀번호가 틀렸습니다."
POST /vuln/auth/login  username=victim&password=1234   → 302, Location: /vuln/auth/me (로그인 성공)
```

몇 번을 틀려도 차단, 지연, 추가 인증 등이 없다. Burp Suite 와 같은 도구로 비밀번호 목록을 자동으로 대입할 수 있다. 비밀번호 정책이 없어 짧고 흔한 비밀번호로도 가입이 가능하여 취약점이 발생한다.

### (C) 평문 저장: DB가 유츨되는 순간 전부 노출

DB에서 `users` 테이블을 조회한다.

```sql
SELECT user_id, username, password FROM users;
```

| username | password | 가입 경로 |
|---|---|---|
| victim | `1234` | `/vuln/auth/signup` |
| securetest | `$2a$10$Qe0...` (60자 해시) | `/secure/auth/signup` |

취약 경로로 가입한 계정은 **비밀번호 원문이 그대로** 보인다. 평문 저장이면 그 결과가 곧 비밀번호다.

### (D) 결과
- (A): 가입된 아이디 목록 확보
- (B): 약한 비밀번호를 쓰는 계정 탈취. 시도 횟수 제한 없음
- (C): DB, 백업, 로그 중 하나만 읽혀도 모든 계정의 비밀번호 노출
- **(A), (B) 연결**: 열거로 후보 아이디를 줄여 더 효율적인 공격이 가능해진다.

---

## 3. 원인 분석

1. **비밀번호를 해시 처리하지 않음**: 검증에는 원문이 필요 없는데 원문을 저장·비교했다. 저장소가 유출되면 방어선이 하나도 남지 않는다.
2. **실패 정보 과다 노출**: 내부 실패 원인(아이디 없음 / 비밀번호 틀림)을 사용자 메시지로 그대로 전달한다.
3. **자동화 공격을 고려하지 않음**: 인증 실패를 상태로 기록하지 않아, 사람이 직접 입력하는 속도를 전제로 한 설계가 되었다.
4. **입력 단계 정책 부재**: 추측하기 쉬운 비밀번호를 가입 단계에서 걸러내지 않았다.
5. **인증을 직접 구현**: 프레임워크가 기본으로 제공하는 방어(해시 비교, 일관된 실패 처리)를 쓰지 않고 직접 만들면서 이런 방어들이 빠졌다.

---

## 4. 패치 (안전 코드 + 차이점)

**인증은 검증된 프레임워크(Spring Security)에 맡기고, 저장은 해시로, 실패 응답은 하나로, 반복 실패는 잠금으로** 처리한다.

`/secure/auth/login`의 POST 처리는 컨트롤러가 아니라 **Spring Security 필터(formLogin)**가 담당한다.

### 4-1. 평문 저장 -> BCrypt 해시 (패치 1)

`common/config/SecurityConfig.java`
```java
// 패치 1: 비밀번호는 BCrypt 해시로 저장&비교
@Bean
public PasswordEncoder passwordEncoder() {
    return new BCryptPasswordEncoder();
}
```

`secure/auth/SecAuthService.java`
```java
User user = User.builder()
        .username(request.username())
        .password(passwordEncoder.encode(request.password()))   // 패치 : BCrypt 해시로 저장
        // ...
        .build();
```

`secure/auth/SecUserDetailsService.java`: DB에 저장된 해시를 Security에 넘긴다. 비교는 Security가 `PasswordEncoder.matches()`로 한다.
```java
@Override
public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
    User user = userRepository.findByUsername(username)
            .orElseThrow(() -> new UsernameNotFoundException(username));

    return org.springframework.security.core.userdetails.User.withUsername(user.getUsername())
            .password(user.getPassword())
            .roles(user.getRole().name())
            .build();
}
```

- BCrypt는 **솔트를 자동으로 생성해 해시 안에 함께 저장**한다. 그래서 같은 비밀번호라도 저장될 때마다 다른 값이 된다.

### 4-2. 사용자 열거 -> 단일 실패 메시지 (패치 2)

`SecUserDetailsService`가 던지는 `UsernameNotFoundException`을 Security가 **`BadCredentialsException`으로 바꿔** 비밀번호가 틀린 경우와 구분하지 않는다. 없는 아이디일 때도 더미 해시와 비교를 한 번 수행해 **응답 시간 차이를 줄인다.**

`common/config/SecurityConfig.java`: 실패 원인과 상관없이 같은 곳으로 보낸다.
```java
.failureHandler((request, response, exception) -> {
    // 패치 2: 실패 원인과 상관없이 같은 메시지
    String username = request.getParameter("username");
    loginAttemptService.loginFailed(username);

    // 패치 3: 이번 실패로 잠겼으면 바로 잠금 문구를 보여줌
    String result = loginAttemptService.isBlocked(username) ? "locked" : "error";
    response.sendRedirect(request.getContextPath() + "/secure/auth/login?" + result);
})
```

`templates/secure/auth-login.html`: 문구는 템플릿에 고정되어 있다.
```html
<p class="error" th:if="${param.error}">아이디 또는 비밀번호가 올바르지 않습니다.</p>
```

### 4-3. 무제한 시도 -> 실패 5회 시 5분 잠금 (패치 3)

`secure/auth/LoginAttemptService.java`
```java
private static final int MAX_FAILURES = 5;
private static final Duration LOCK_DURATION = Duration.ofMinutes(5);

// 실습용 메모리 저장소 (서버를 재시작하면 초기화). 운영에서는 Redis 등 TTL이 있는 저장소 사용
private final Map<String, Attempt> attempts = new ConcurrentHashMap<>();

public boolean isBlocked(String username) {
    Attempt attempt = attempts.get(key(username));
    return attempt != null && attempt.isLocked();
}

// 실패를 DB 사용자가 아니라 '입력한 아이디 문자열' 기준으로 셈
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
```

`secure/auth/LoginAttemptFilter.java`: 잠긴 아이디는 **인증을 시도하기 전에** 차단한다. 잠긴 동안에는 비밀번호가 맞아도 로그인되지 않는다.
```java
@Override
protected boolean shouldNotFilter(HttpServletRequest request) {
    // 로그인 처리 요청(POST /secure/auth/login)에만 적용
    return !("POST".equals(request.getMethod())
            && "/secure/auth/login".equals(request.getServletPath()));
}

@Override
protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
        throws ServletException, IOException {
    if (loginAttemptService.isBlocked(request.getParameter("username"))) {
        response.sendRedirect(request.getContextPath() + "/secure/auth/login?locked");
        return;
    }
    chain.doFilter(request, response);
}
```

`common/config/SecurityConfig.java`: 필터를 등록하고, 로그인에 성공하면 기록을 지운다.
```java
.addFilterBefore(new LoginAttemptFilter(loginAttemptService), UsernamePasswordAuthenticationFilter.class)

.formLogin(form -> form
        .loginPage("/secure/auth/login")
        .loginProcessingUrl("/secure/auth/login")
        .successHandler((request, response, authentication) -> {
            loginAttemptService.loginSucceeded(authentication.getName());
            response.sendRedirect(request.getContextPath() + "/secure/auth/me");
        })
        // failureHandler는 4-2 참조
        .permitAll())
```

| 시도 | 화면 문구 |
|---|---|
| 1~4번째 실패 | 아이디 또는 비밀번호가 올바르지 않습니다. |
| 5번째 실패 | 로그인 실패가 반복되어 잠시 로그인이 제한되었습니다. |
| 이후 5분 동안 | 같은 잠금 문구 (필터가 인증 전에 차단) |


### 4-4. 약한 비밀번호 -> 가입 시 비밀번호 정책 (패치 3 보조)

`secure/auth/SignupRequest.java`
```java
// 비밀번호 정책
// 상한 64자 + ASCII만 허용
@NotBlank(message = "비밀번호를 입력하세요.")
@Pattern(regexp = "^(?=.*[A-Za-z])(?=.*\\d)(?=.*[^A-Za-z\\d])[\\x21-\\x7E]{8,64}$",
        message = "비밀번호는 8~64자이며 영문·숫자·특수문자를 모두 포함해야 합니다.")
String password,
```

`secure/auth/SecAuthPageController.java`: `@Valid`로 검증하고, 실패하면 필드별 오류를 다시 보여준다.
```java
@PostMapping("/signup")
public String signup(@Valid @ModelAttribute SignupRequest signupRequest, BindingResult bindingResult) {
    if (bindingResult.hasErrors()) {
        return "secure/auth-signup";
    }
    // ...
}
```

### 취약 vs 안전

| 구분 | 취약 (`vuln`) | 안전 (`secure`) |
|---|---|---|
| 인증 처리 | 컨트롤러에서 직접 비교 + `HttpSession` | Spring Security `formLogin` (필터가 처리) |
| 비밀번호 저장 | 평문 | BCrypt (솔트 + cost) |
| 비밀번호 비교 | `String.equals` | `PasswordEncoder.matches` |
| 실패 메시지 | 아이디 없음 / 비밀번호 틀림 구분 | "아이디 또는 비밀번호가 올바르지 않습니다." 하나 |
| 없는 아이디 처리 | 즉시 다른 메시지 | 더미 해시 비교 후 같은 실패 처리 |
| 반복 실패 | 무제한 | 5회 실패 → 5분 잠금 (없는 아이디도 동일) |
| 비밀번호 정책 | 없음 (`1`도 가능) | 8~64자, 영문·숫자·특수문자 포함 |
| (A) 열거 시도 | 가입 여부 판별 가능 | 항상 같은 응답 |
| (B) 대입 시도 | 차단 없이 성공 | 5번째 실패부터 잠금 |
| (C) DB 조회 | 비밀번호 원문 | `$2a$10$...` 해시 |


---

## 5. 대응 가이드 (OWASP / KISA)

1. **비밀번호는 적응형 단방향 해시로 저장**: BCrypt, Argon2, scrypt, PBKDF2. 평문, 복호화 가능한 암호화, 솔트 없는 빠른 해시(MD5/SHA-256 단독)는 금지한다.
2. **인증 실패 응답은 하나로**: 메시지뿐 아니라 상태 코드, 리다이렉트 위치, 응답 시간까지 같게 맞춘다. 회원가입, 비밀번호 찾기 등 다른 경로로도 열거가 가능하다는 점을 염두에 둔다.
3. **반복 시도 제한**: 입력 아이디 기준 잠금과 IP 기준 속도 제한을 함께 쓴다. 잠금은 **임시 잠금**으로 둔다. 영구 잠금은 타인이 일부러 실패를 반복해 계정을 잠그는 서비스 방해에 악용될 수 있다. 필요하면 CAPTCHA를 추가한다.
4. **비밀번호 정책**: KISA 권고(3종류 조합 8자 이상, 2종류 조합 10자 이상)를 따른다. 복잡도보다 **길이**를 우선하고, 유출된 비밀번호 목록과 대조하는 방식도 권장된다 (NIST SP 800-63B).
5. **다중 인증(MFA)**: 비밀번호가 유출되어도 계정 탈취를 막는 가장 효과적인 추가 방어다.
6. **검증된 인증 프레임워크 사용**: 인증 로직을 직접 만들지 않고 Spring Security 같은 프레임워크의 기본 방어를 활용한다.
7. **인증 실패 로깅·모니터링**: 짧은 시간에 몰리는 실패를 탐지한다. 단, 로그에 비밀번호 값이 남지 않게 한다.

참조: OWASP Top 10 A07:2025 – Authentication Failures, A04:2025 – Cryptographic Failures, OWASP Authentication Cheat Sheet, OWASP Password Storage Cheat Sheet, KISA 『소프트웨어 개발보안 가이드』 암호화되지 않은 중요정보 / 취약한 비밀번호 허용 / 반복된 인증시도 제한 기능 부재 / 오류 메시지 정보노출 항목.