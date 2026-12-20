# 접근 제어 실패 (Broken Access Control)

## 0. 개념 정리

**접근 제어(Access Control)**, 즉 **인가(Authorization)**는 "로그인한 이 사용자가 **이 자원에 대해 해당 동작을 해도 되는가**"를 확인하는 과정이다. 03회차의 인증이 "누구인가"를 확인했다면, 인가는 그 사용자가 **무엇을 할 수 있는가**를 정한다. 공격자의 목표는 두 가지다. **자기 권한 밖의 데이터를 보거나 바꾸는 것**, 또는 **더 높은 권한의 기능을 실행하는 것**.

핵심 원인은 **권한 확인을 서버가 하지 않고 화면에 맡기는 것**이다. 화면에서 단순히 렌더링 하지 않는 것은 **"보이지 않게" 했을 뿐 "접근할 수 없게" 한 것이 아니다.** 요청은 화면이 아니라 URL과 파라미터로 만들어지므로, 공격자는 화면에 없는 요청도 얼마든지 직접 보낼 수 있다.
이번 구현은 세 가지 취약점으로 구성되어 있다.

1. **비밀글 열람** : 글 번호만 바꾸면 남의 비밀글을 볼 수 있다.
2. **남의 글 수정·삭제** : 글 번호만 알면 작성자가 아니어도 수정, 삭제할 수 있다.
3. **관리자 기능 실행** : 일반 사용자가 관리자 페이지에 들어가 자기 권한을 ADMIN으로 올릴 수 있다.

주요 유형:
- **수평 권한 상승(Horizontal Privilege Escalation)** : 같은 권한을 가진 **다른 사용자의 자원**에 접근한다. 요청 속 식별자(글 번호, 회원 번호)를 바꿔 남의 자원에 접근하는 **IDOR(Insecure Direct Object Reference)**가 대표적이다. (1, 2번)
- **수직 권한 상승(Vertical Privilege Escalation)** : 자기보다 **높은 권한의 기능**을 실행한다. 일반 사용자가 관리자 기능을 쓰는 경우다. (3번)
- **강제 탐색(Forced Browsing)** : 화면에 링크가 없는 URL을 직접 입력해 접근한다. `/admin`처럼 추측하기 쉬운 경로가 주요 대상이다.
- **파라미터·토큰 변조** : 요청에 담긴 `role`, `userId`, 숨은 필드, 쿠키, JWT 클레임 값을 바꿔서 서버가 그 값을 그대로 믿게 만든다.

영향: 타인의 개인정보·비밀글 유출, 데이터 변조·삭제, 관리자 권한 탈취 시 서비스 전체 장악

OWASP Top 10에서는 **A01:2025 - Broken Access Control**에 해당한다.

---

## 1. 취약 코드 + 취약한 이유

### 대상 기능
**게시판**(`/vuln/access` : 목록,상세,수정,삭제)과 **관리자 페이지**(`/vuln/access/admin`: 회원 목록,권한 변경). 로그인은 03회차에서 만든 `HttpSession` 로그인(`LoginUserResolver`)을 그대로 사용한다. **로그인 여부(인증)는 확인하지만, 그 사용자에게 권한이 있는지(인가)는 확인하지 않는다.**

목록은 공개글과 내 글만 보이도록 의도했다.

`common/repository/PostRepository.java` : 게시글 목록을 불러오는 쿼리 자체는 남의 비밀글을 제대로 걸러 낸다.
```java
@Query("""
SELECT p
FROM Post p
JOIN FETCH p.author
WHERE p.secret = false OR p.author.id = :userId
ORDER BY p.id DESC
""")
List<Post> findVisiblePosts(@Param("userId") Long userId);
```

### 취약 코드
`vuln/access/AccessPostService.java` : 목록만 걸러 내고, 상세 조회·수정·삭제는 **글 번호 하나만** 받는다.

```java
// 게시글 목록: 공개글 + 내 글만 조회 가능, 남의 비밀글은 목록에 안 보일 뿐 접근 자체가 막혀 있는 것은 X
@Transactional(readOnly = true)
public List<PostDetailResponse> findVisiblePosts(Long loginUserId) {
    return postRepository.findVisiblePosts(loginUserId).stream()
            .map(PostDetailResponse::from)
            .toList();
}

// 취약점 1: 게시글 번호만으로 조회하여 비밀글 여부, 작성자 본인 여부 확인 X (IDOR)
@Transactional(readOnly = true)
public PostDetailResponse findById(Long postId) {
    return postRepository.findById(postId)
            .map(PostDetailResponse::from)
            .orElseThrow();
}

// 취약점 2: 게시글 수정 요청한 사람의 작성자 인증 X, 글 번호만 알면 남의 글 수정 가능
@Transactional
public void update(Long postId, String title, String content, boolean secret) {
    Post post = postRepository.findById(postId).orElseThrow();
    post.update(title, content, secret);
}

// 취약점 2: 게시글 삭제 요청에 작성자 인증 X
@Transactional
public void delete(Long postId) {
    postRepository.deleteById(postId);
}
```

`vuln/access/AccessPageController.java` : 모든 핸들러가 **로그인 여부만** 확인한다.

```java
@GetMapping("/posts/{id}")
public String detail(@PathVariable Long id, HttpServletRequest request, Model model) {
    LoginUser loginUser = loginUserOrNull(request);

    if (loginUser == null) {
        return REDIRECT_LOGIN;
    }

    // 취약점 1: 로그인 여부만 확인, 이 글을 볼 권한(비밀글이면 작성자 본인인지)은 확인 X
    model.addAttribute("loginUser", loginUser);
    model.addAttribute("post", postService.findById(id));
    return "vuln/access-post";
}

@PostMapping("/posts/{id}/edit")
public String update(@PathVariable Long id,
                     @RequestParam String title, @RequestParam String content,
                     @RequestParam(defaultValue = "false") boolean secret,
                     HttpServletRequest request) {
    LoginUser loginUser = loginUserOrNull(request);
    if (loginUser == null) {
        return REDIRECT_LOGIN;
    }
    // 취약점 2: 로그인 사용자가 작성자인지 확인하지 않고 게시글 수정
    postService.update(id, title, content, secret);
    return "redirect:/vuln/access/posts/" + id;
}

....
```

`vuln/access/AccessAdminService.java` : 요청한 사람이 누구든 권한을 바꾼다.

```java
// 취약점 3: 요청한 사람이 ADMIN인지 여부 확인 X, 일반 회원이 자기 자신을 ADMIN으로 승격 가능
@Transactional
public void changeRole(Long userId, UserRole role) {
    User user = userRepository.findById(userId).orElseThrow();
    user.changeRole(role);
}
```

템플릿: 버튼과 링크를 **화면에서만** 숨긴다.

```html
<!-- templates/vuln/access-post.html : 수정·삭제 버튼 -->
<!-- 취약점 2: 수정·삭제 버튼을 작성자에게만 '보여줄' 뿐, 서버는 작성자를 확인하지 않음 -->
<div class="actions" th:if="${post.authorId == loginUser.id}">
    ...
</div>

<!-- templates/vuln/access.html : 관리자 링크 -->
<!-- 취약점 3: 관리자 링크를 ADMIN에게만 보여줄 뿐, /vuln/access/admin 자체는 막혀 있지 않음 -->
<span th:if="${loginUser.role.name() == 'ADMIN'}">· <a th:href="@{/vuln/access/admin}">관리자 페이지</a></span>
```

### 왜 취약한가
- **취약점 1 (비밀글 열람, IDOR)** : 게시글 목록 쿼리는 남의 비밀글을 걸러 내지만, 상세 조회는 `findById(postId)`로 **번호만 맞으면 무엇이든** 열람 가능하다. "목록에 안 보인다"는 것만으로 비밀글이 보호됨을 보장할 순 없다.
- **취약점 2 (남의 글 수정·삭제)** : `update(postId, ...)`, `delete(postId)`에는 **요청한 사람이 누구인지가 전달되지 않는다.** 서비스는 작성자 본인이 아니여도 무조건 실행한다. 수정·삭제 버튼을 작성자에게만 보여주는 `th:if`는 화면 표시일 뿐이고, 요청 자체를 막지 못한다.
- **취약점 3 (관리자 기능)** : 관리자 링크를 ADMIN에게만 보여주면 막힌다고 생각했지만, 컨트롤러는 로그인 여부만 확인한다. URL을 아는 USER라면 관리자 화면에 들어갈 수 있고, 권한 변경 요청까지 보내 **스스로 ADMIN이 될 수 있다.**

---

## 2. 공격 재현

먼저 취약 로그인(`/vuln/auth/login`)에 쓸 USER 계정 두 개를 준비한다 (예: `alice`(user_id 2), `bob`(user_id 3)).
게시판 요청은 모두 로그인한 상태(`JSESSIONID` 쿠키 보유)에서 보낸다.

### (A) 비밀글 열람 : 글 번호 직접 입력

bob으로 로그인해 비밀글을 작성한다.
```
POST /vuln/access/posts
title=bob의 비밀 메모&content=다음 주 발표 자료 초안&secret=true
```
- 목록에서 글 번호 확인 (예: `7`)

alice로 다시 로그인한다. `/vuln/access` 목록에는 7번 글이 보이지 않는다. 주소창에 번호를 직접 넣는다.
```
GET /vuln/access/posts/7
```
- 200, `비밀글` 표시와 함께 bob의 제목·본문이 그대로 나온다.

번호를 바꿔 요청을 보내면 모든 비밀글을 열람할 수 있다. Burp Suite 같은 도구로 번호 대입을 자동화할 수도 있다. 없는 번호는 500, 있는 번호는 200으로 응답이 달라서 **어떤 번호에 글이 있는지**도 알 수 있다.

### (B) 남의 글 수정·삭제 : 버튼 없이 요청 직접 전송

alice 세션으로 bob 글의 수정 화면 주소를 직접 입력한다.
```
GET /vuln/access/posts/7/edit
```
- 200, bob의 글이 채워진 수정 폼이 열린다.

수정 요청을 보낸다. `secret` 파라미터를 빼면 기본값 `false`가 적용되어 **비밀글이 공개글로 바뀐다.**
```
POST /vuln/access/posts/7/edit
title=변조된 제목&content=alice가 바꾼 내용
```
- 302, Location: `/vuln/access/posts/7` (작성자는 bob 그대로, 내용과 공개 여부만 바뀜)

삭제 버튼은 화면에 없으므로 개발자 도구 콘솔에서 요청을 만든다. 혹은 Postman 등에서 요청을 직접 보낼 수도 있다. 
```js
fetch('/vuln/access/posts/7/delete', { method: 'POST' })
  .then(r => console.log(r.status));
```
- 200 (리다이렉트를 따라간 목록 응답), 7번 글 삭제

### (C) 수직 권한 상승: 관리자 페이지 접근 + 자기 승격

alice(USER) 세션으로 관리자 주소를 직접 입력한다.
```
GET /vuln/access/admin
```
- 200, 전체 회원 목록이 나온다. 화면 위쪽에는 `현재 접속: alice (USER)`가 그대로 찍힌다.

자기 자신(user_id 2)의 권한을 바꾼다.
```
POST /vuln/access/admin/users/2/role
role=ADMIN
```
- 302, Location: `/vuln/access/admin`

```sql
SELECT user_id, username, role FROM users WHERE user_id = 2;
```

| user_id | username | role |
|---|---|---|
| 2 | alice | ADMIN |

세션에 저장된 `LoginUser`는 로그인한 시점의 role을 담고 있다. 그래서 다시 로그인하면 게시판에 관리자 링크가 나타난다.

### (D) 결과
- (A): 남의 비밀글 전부 열람, 글 번호별 존재 여부까지 파악
- (B): 남의 글 변조·삭제, 비밀글 강제 공개
- (C): 일반 사용자가 관리자로 승격. 이후 다른 회원의 권한도 마음대로 바꿀 수 있다.
- **(A)~(C) 공통**: 필요한 것은 **로그인 하나**뿐이다. 회원가입이 열려 있는 서비스라면 사실상 누구나 공격할 수 있다.

---

## 3. 원인 분석

1. **화면 제어를 접근 제어로 착각**: 목록 필터, 버튼 `th:if`, 관리자 링크 숨김은 모두 **응답 화면만** 바꾼다. 요청은 주소창, 개발자 도구, curl, Burp Suite로 얼마든지 직접 만들 수 있다.
2. **인증과 인가를 구분하지 않음**: "로그인했는가"만 확인하고 끝냈다. "로그인한 사용자", "이 글의 작성자", "관리자"를 구분하지 않는다.
3. **권한 판단에 필요한 정보가 서비스에 전달되지 않음**: `update(postId, ...)`처럼 시그니처에 요청자가 없어서, 서비스 계층에는 판단할 근거가 없다.
4. **기본 허용 구조**: 권한 검사를 핸들러마다 직접 넣어야 하는 구조라서, 넣지 않은 곳은 그대로 열린다. 새 기능을 추가할 때도 같은 실수가 반복될 수 있다.

---

## 4. 패치 (안전 코드 + 차이점)

**권한 판단은 서버에서, 요청마다, 인증된 사용자를 기준으로** 한다. 화면에서 숨기는 것은 편의 기능으로만 남긴다.

로그인 확인은 03회차에서 만든 `SecurityConfig`의 `anyRequest().authenticated()`가 맡는다. 로그인하지 않은 요청은 컨트롤러에 도달하기 전에 로그인 페이지로 이동하므로, 안전 버전 컨트롤러에는 `loginUserOrNull` 같은 반복 확인이 없다. 컨트롤러는 Security가 넘겨주는 `Authentication`에서 요청자를 꺼내 서비스에 전달한다.

### 4-1. 비밀글 열람 : 작성자 확인 + 404 응답 (패치 1)

`secure/access/SecAccessPostService.java`
```java
// 패치 1: 요청자를 받아 열람 권한 확인, 남의 비밀글은 404
@Transactional(readOnly = true)
public PostDetailResponse findReadable(Long postId, String username) {
    return PostDetailResponse.from(getReadablePost(postId, username));
}

// 공개글이거나, 비밀글이면 작성자 본인일 때만 반환
private Post getReadablePost(Long postId, String username) {
    Post post = postRepository.findById(postId)
            .orElseThrow(SecAccessPostService::postNotFound);
    if (post.isSecret() && !isAuthor(post, username)) {
        // 403이 아니라 404 -> 해당 번호의 비밀글이 '존재한다'는 사실도 알려주지 않음
        throw postNotFound();
    }
    return post;
}

// 비교 기준은 클라이언트가 보낸 값이 아니라 Security가 인증한 사용자(username)
private boolean isAuthor(Post post, String username) {
    return post.getAuthor().getUsername().equals(username);
}

private static ResponseStatusException postNotFound() {
    return new ResponseStatusException(HttpStatus.NOT_FOUND, "게시글을 찾을 수 없습니다.");
}
```

`secure/access/SecAccessPageController.java`
```java
@GetMapping("/posts/{id}")
public String detail(@PathVariable Long id, Authentication authentication, Model model) {
    // 패치 1: 요청자를 함께 넘겨 서비스에서 게시글 열람 권한 확인
    model.addAttribute("loginUser", authService.findMyInfo(authentication.getName()));
    model.addAttribute("post", postService.findReadable(id, authentication.getName()));
    return "secure/access-post";
}
```

- 요청자는 `authentication.getName()`, 즉 **로그인할 때 Security가 세션에 저장한 인증 정보**에서 꺼낸다. 요청 파라미터로 받지 않으므로 공격자가 바꿀 수 없다.
- 남의 비밀글을 403으로 막으면 "그 번호에 비밀글이 존재한다"는 사실이 드러난다. 그래서 **없는 글과 같은 404**로 응답한다.

### 4-2. 남의 글 수정·삭제 : 요청자를 받아 작성자 확인 (패치 2)

서비스 시그니처에 **요청자(`username`)를 추가한다**
```java
// 취약 (vuln/access/AccessPostService.java)
public void update(Long postId, String title, String content, boolean secret)
public void delete(Long postId)

// 안전 (secure/access/SecAccessPostService.java)
public void update(Long postId, String username, String title, String content, boolean secret)
public void delete(Long postId, String username)
```

`secure/access/SecAccessPostService.java`
```java
// 패치 2: 수정 화면도 작성자 본인만 허용
@Transactional(readOnly = true)
public PostDetailResponse findEditable(Long postId, String username) {
    return PostDetailResponse.from(getOwnedPost(postId, username));
}

// 패치 2: 요청자(username)를 받아 작성자 본인일 때만 수정 허용
@Transactional
public void update(Long postId, String username, String title, String content, boolean secret) {
    getOwnedPost(postId, username).update(title, content, secret);
}

// 패치 2: 요청자(username)를 받아 작성자 본인일 때만 삭제 허용
@Transactional
public void delete(Long postId, String username) {
    postRepository.delete(getOwnedPost(postId, username));
}

// 읽을 수 있는 글 중에서 작성자 본인 글만 반환
private Post getOwnedPost(Long postId, String username) {
    Post post = getReadablePost(postId, username);
    if (!isAuthor(post, username)) {
        // 남의 공개글은 이미 볼 수 있는 글이므로 숨길 필요 없이 403
        throw new AccessDeniedException("작성자만 수정·삭제할 수 있습니다.");
    }
    return post;
}
```

`secure/access/SecAccessPageController.java`
```java
@PostMapping("/posts/{id}/edit")
public String update(@PathVariable Long id,
                     @RequestParam String title, @RequestParam String content,
                     @RequestParam(defaultValue = "false") boolean secret,
                     Authentication authentication) {
    // 패치 2: 요청자를 넘겨 작성자 본인일 때만 수정 허용
    postService.update(id, authentication.getName(), title, content, secret);
    return "redirect:/secure/access/posts/" + id;
}

@PostMapping("/posts/{id}/delete")
public String delete(@PathVariable Long id, Authentication authentication) {
    // 패치 2: 요청자를 넘겨 작성자 본인일 때만 삭제 허용
    postService.delete(id, authentication.getName());
    return "redirect:/secure/access";
}
```

- `getOwnedPost`는 `getReadablePost`를 먼저 거친다. 그래서 **남의 비밀글은 404, 남의 공개글은 403**으로 응답이 갈린다.
- `AccessDeniedException`은 Spring Security의 예외 처리 필터(`ExceptionTranslationFilter`)가 받아서 403 응답으로 바꾼다.

### 4-3. 관리자 기능 : URL 규칙 + 메서드 보안 이중 검사 (패치 3)

`common/config/SecurityConfig.java`: 관리자 경로는 URL 단위로 ADMIN만 허용한다. `@EnableMethodSecurity`로 메서드 보안도 켠다.
```java
@Configuration
@EnableWebSecurity
@EnableMethodSecurity   // 접근 제어 패치 3-2: @PreAuthorize 사용
public class SecurityConfig {
    // ...
    .authorizeHttpRequests(auth -> auth
            .requestMatchers("/", "/index.html", "/error").permitAll()
            .requestMatchers("/secure/sqli/**", "/secure/xss/**").permitAll()
            .requestMatchers("/secure/auth/signup", "/secure/auth/login").permitAll()
            // access control 패치: 관리자 기능은 URL 단위로 ADMIN만 접근 가능 조치
            .requestMatchers("/secure/access/admin/**").hasRole("ADMIN")
            .anyRequest().authenticated())
```

`secure/access/SecAccessAdminService.java`: 서비스 클래스 자체에도 권한 검사를 붙인다.
```java
@Service
@RequiredArgsConstructor
// 패치: 클래스 내부 모든 메서드를 ADMIN만 실행 가능하도록 제한
@PreAuthorize("hasRole('ADMIN')")
public class SecAccessAdminService {
    // findAllUsers(), changeRole() 모두 ADMIN만 실행
}
```

- `hasRole("ADMIN")`은 `ROLE_ADMIN` 권한이 있는지 확인한다. 03회차의 `SecUserDetailsService`가 `.roles(user.getRole().name())`으로 DB의 role 앞에 `ROLE_`을 붙여 두었기 때문에 그대로 연결된다.
- **이중으로 검사하는 이유**: URL 규칙은 경로 문자열에 묶여 있어서, 경로를 바꾸거나 같은 기능을 다른 컨트롤러에서 호출하면 빠지기 쉽다. `@PreAuthorize`는 **기능(메서드) 자체**에 붙어 있으므로 어느 경로로 호출되든 ADMIN이 아니면 실행되지 않는다.

### 4-4. 패치 확인

secure 로그인은 BCrypt로 비교하므로 `/secure/auth/signup`으로 가입한 계정을 쓴다. 관리자 계정은 가입 후 DB에서 role만 바꾸고(`UPDATE users SET role = 'ADMIN' WHERE username = '...';`), 다시 로그인해야 권한이 반영된다.

| 요청 (USER A가 B의 자원에) | 취약 | 안전 |
|---|---|---|
| B의 비밀글 상세·수정 화면 | 200, 본문 노출 | 404 |
| B의 공개글 수정 화면 | 200 | 403 |
| B의 글 수정·삭제 `POST` | 302, 변조·삭제됨 | 403 (비밀글은 404) |
| 없는 글 번호 | 500 | 404 |
| A(USER)의 `GET /admin` | 200 | 403 |
| A(USER)의 자기 승격 `POST /admin/users/{id}/role` | 302, ADMIN 승격 | 403 |
| ADMIN 계정의 `GET /admin` | 200 | 200 |

안전 체인은 CSRF 검사가 켜져 있다. 그래서 콘솔에서 토큰 없이 `fetch`를 보내면 작성자 확인에 닿기 전에 **CSRF 필터에서 먼저 403**이 난다. 작성자 확인이 동작하는지 보려면 A의 `/secure/access` 화면에서 A 자신의 토큰을 함께 보낸다.
```js
fetch('/secure/access/posts/7/delete', {
  method: 'POST',
  headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
  body: '_csrf=' + encodeURIComponent(document.querySelector('input[name=_csrf]').value)
}).then(r => console.log(r.status));   // 공개글이면 403, 비밀글이면 404
```

### 취약 vs 안전

| 구분 | 취약 (`vuln`) | 안전 (`secure`) |
|---|---|---|
| 로그인 확인 | 핸들러마다 `loginUserOrNull`로 직접 확인 | `anyRequest().authenticated()` 한 곳에서 처리 |
| 요청자 식별 | 세션의 `LoginUser` (서비스에는 전달 안 함) | `Authentication.getName()`을 서비스에 전달 |
| 상세 조회 | `findById(postId)` | `findReadable(postId, username)` |
| 비밀글 접근 | 번호만 알면 열람 | 작성자만, 그 외 404 |
| 수정·삭제 | 작성자 확인 없음 | 작성자만, 그 외 403 (비밀글은 404) |
| 버튼·링크 숨김 | 유일한 '방어' | 화면 편의 (실제 차단은 서버) |
| 관리자 기능 | 로그인만 하면 실행 | `hasRole("ADMIN")` + `@PreAuthorize` 이중 검사 |
| (A) 비밀글 번호 대입 | 본문 노출 | 404 |
| (B) 남의 글 수정·삭제 | 성공 | 403 / 404 |
| (C) 관리자 접근·자기 승격 | 성공 | 403 |


---

## 5. 대응 가이드 (OWASP / KISA)

1. **기본 거부(Deny by Default)**: 공개 자원만 명시적으로 열고 나머지는 모두 막는다. 새 기능에서 검사를 빠뜨려도 열리지 않게 하는 것이 목적이다. (`anyRequest().authenticated()`를 마지막 규칙으로 둔다.)
2. **서버에서, 요청마다 검사**: 화면 숨김, 클라이언트 검증, 숨은 필드, 쿠키 값은 방어 수단이 아니다. 모든 요청에서 서버가 다시 판단한다.
3. **객체 단위 소유권 확인 (IDOR 방지)**: 자원을 꺼낼 때 요청자를 기준으로 확인한다. 조회 후 비교하거나, 조건을 쿼리에 넣는다(`WHERE post_id = ? AND user_id = ?`). 요청자 식별값은 **요청 파라미터가 아니라 인증 정보(세션, SecurityContext)**에서 가져온다.
4. **권한 검사를 한 곳에 모으고 프레임워크 기능 활용**: 핸들러마다 흩어진 `if`문 대신 URL 규칙(`authorizeHttpRequests`)과 메서드 보안(`@PreAuthorize`)을 쓴다. 관리자 기능처럼 중요한 기능은 여러 계층에서 이중으로 검사한다.
5. **존재 여부 노출 최소화**: 권한 없는 자원은 상황에 따라 404로 응답해 존재 자체를 숨긴다. 추측하기 어려운 식별자(UUID)는 공격을 어렵게 할 뿐, 권한 검사를 대신하지 못한다.
6. **권한 변경 시 기존 세션 정리**: Security도 로그인 시점의 권한을 세션에 보관한다. 그래서 ADMIN을 USER로 내려도, 그 사용자의 기존 세션은 다시 로그인하기 전까지 ADMIN으로 남는다. 권한을 바꾸면 해당 사용자의 세션을 만료시키거나 권한을 다시 읽도록 한다. (이번 구현에서는 다루지 않음)
7. **관리자 기능 분리와 기록**: 관리자 경로를 일반 사용자 기능과 분리하고, 가능하면 접근 IP를 제한한다. 권한 변경 같은 중요 작업은 누가, 언제, 무엇을 바꿨는지 로그로 남긴다.
8. **접근 제어 테스트**: "사용자 A의 세션으로 B의 자원 요청", "USER 세션으로 관리자 기능 요청" 같은 테스트를 작성해, 이후 변경에서 검사가 빠지지 않게 한다.

참조: OWASP Top 10 A01:2025 – Broken Access Control, OWASP Authorization Cheat Sheet, OWASP Insecure Direct Object Reference Prevention Cheat Sheet, KISA 『소프트웨어 개발보안 가이드』 부적절한 인가 / 적절한 인증 없는 중요 기능 허용 항목, KISA 『주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드』 불충분한 인가 / 관리자 페이지 노출 항목.