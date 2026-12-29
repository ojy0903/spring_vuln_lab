# 서버 사이드 템플릿 인젝션 (SSTI, Server-Side Template Injection)

## 0. 개념 정리

**SSTI(Server-Side Template Injection)**는 애플리케이션이 사용자 입력값을 템플릿 엔진에 **데이터가 아니라 템플릿 코드로** 넘겨 컴파일·실행할 때, 공격자가 입력에 템플릿 표현식을 입력하여 **서버에서 그 표현식을 실행**시키는 공격이다.

핵심 원인은 SQLi/XSS와 같은 **코드와 데이터의 경계 붕괴**이다. SQLi는  DB 쿼리에서, XSS는 브라우저가 받는 HTML에서 공격이 실행되고, SSTI는 **서버의 템플릿 엔진**에서 실행된다. 개발자는 사용자가 쓴 본문을 화면에 보여줄 글자로 의도했지만, 엔진 입장에서 해당 입력 값이 출력할 텍스트인지 실행할 표현식인지 구분할 방법이 없는 경우가 발생한다. `${...}`나 `[[${...}]]` 등의 입력이 표현식으로 해석되는 순간 공격이 성립한다.

주요 유형:
- **데이터 노출**: 템플릿에 넘긴 객체의 필드 혹은 메서드를 표현식으로 꺼낸다.
- **원격 코드 실행(RCE)**: 표현식에서 `Runtime`, `ProcessBuilder`, 혹은 엔진 내장 유틸리티(FreeMarker `Execute`)로 임의 클래스를 만들어 **OS 명령을 실행**한다. 엔진·버전·설정에 따라 가능 여부가 달라진다.

영향: 서버 내부 정보·크리덴셜 유출, OS 명령 실행으로 인한 서버 장악, 내부망 침투. RCE 등

OWASP Top 10에서는 **A05:2025 – Injection**에 해당한다.

---

## 1. 취약 코드 + 취약한 이유

### 대상 기능
게시글 작성 화면의 **본문 미리보기**(`/vuln/ssti`). 작성자가 본문에 `[[${author.nickname}]]`(Thymeleaf) 또는 `${author.nickname}`(FreeMarker) 같은 **서식**을 넣으면, 등록 전 미리보기에서 그 자리에 작성자 정보가 자동으로 채워지도록 의도했다. 화면 렌더링용 엔진과 별개로, 미리보기 전용 렌더링 엔진을 서비스에 직접 만들어 둔다.

### 취약 코드
`vuln/ssti/SstiPreviewService.java` — 본문을 통째로 템플릿으로 컴파일한다.

```java
// 화면 렌더링용 엔진과 다른 별도 렌더링 엔진 직접 생성
private final SpringTemplateEngine thymeleafEngine = createThymeleafEngine();
private final Configuration freemarkerConfig = createFreemarkerConfig();

// 1단계: Thymeleaf
public String renderThymeleaf(String content) {
    Context context = new Context();
    // 취약점 2: 이름만 필요한데 비밀번호까지 담긴 엔티티를 통째로 전달
    context.setVariable("author", sampleAuthor());

    // 취약점 1: 게시글 본문을 데이터가 아니라 템플릿 코드로 처리 (SSTI)
    return thymeleafEngine.process(content, context);
}

// 2단계: FreeMarker
public String renderFreemarker(String content) throws IOException, TemplateException {
    // 취약점 1: 본문을 그대로 템플릿으로 컴파일
    Template template = new Template("preview", content, freemarkerConfig);

    StringWriter out = new StringWriter();
    // 취약점 2: 엔티티를 통째로 전달
    template.process(Map.of("author", sampleAuthor()), out);
    return out.toString();
}

private static SpringTemplateEngine createThymeleafEngine() {
    SpringTemplateEngine engine = new SpringTemplateEngine();
    engine.setTemplateResolver(new StringTemplateResolver()); // 전달받은 문자열 자체를 템플릿으로 사용
    return engine;
}

private static Configuration createFreemarkerConfig() {
    // 취약점 3: ?new() 제한(setNewBuiltinClassResolver)을 설정하지 않음
    // -> Execute 클래스를 생성해 OS 명령 실행 가능 (RCE)
    Configuration config = new Configuration(Configuration.VERSION_2_3_34);
    config.setTemplateExceptionHandler(TemplateExceptionHandler.RETHROW_HANDLER);
    config.setLogTemplateExceptions(false);
    return config;
}
```

`vuln/ssti/SstiPageController.java` — 본문을 검증 없이 서비스로 넘기고, 컴파일이 실패하면 **엔진의 원본 오류 메시지를 화면에 그대로** 노출한다.

```java
try {
    model.addAttribute("thPreview", previewService.renderThymeleaf(content));
} catch (Exception e) {
    model.addAttribute("thError", rootMessage(e));   // 취약점: 엔진 오류 원문 노출
}
```

### 왜 취약한가
- **취약점 1 (본문을 템플릿으로 컴파일)** - `StringTemplateResolver`로 Thymeleaf를, `new Template(...)`로 FreeMarker를 만들면, 입력 문자열 자체가 템플릿이 된다. 이로 인해 **데이터로 쓰려던 입력이 코드로 해석되어 실행된다.**
- **취약점 2 (엔티티 전체 전달)** - 불필요한 비밀번호·이메일·권한·코인 데이터가 담긴 `User` 엔티티를 그대로 변수로 넘겼다. 표현식이 실행되는 순간 `${author.password}`로 **비밀번호 유출이 가능하다.**
- **취약점 3 (FreeMarker `?new()` 미제한)** - FreeMarker는 `"클래스명"?new()`로 `TemplateModel` 계열 클래스의 인스턴스를 만들 수 있다. `setNewBuiltinClassResolver(...)`로 막아 두지 않으면 **OS 명령 실행이 가능해진다** 

---

## 2. 공격 재현

작성 화면에서 본문에 페이로드를 넣고 **미리보기**를 누른다. 아래는 취약 서비스를 직접 실행해 확인한 결과다.

### (A) Thymeleaf — 표현식 평가 + 비밀번호 노출

정상 사용(의도한 서식):
```
본문: [[${author.nickname}]]님의 글입니다.
→ dummyUser님의 글입니다.
```

표현식이 실제로 실행되는지 확인:
```
본문: [[${7*7}]]
→ 49
```
`49`가 나오면 입력이 데이터가 아니라 **표현식으로 평가**된다고 볼 수 있다.

넘겨받은 엔티티에서 비밀번호를 꺼낸다:
```
본문: [[${author.password}]]
→ dummy-password-1234

본문: [[${author.email}]] / [[${author.role}]] / [[${author.coin}]]
→ dummyUser@example.com / USER / 1000
```
미리보기에는 닉네임만 필요했지만, 엔티티 전체를 넘긴 탓에 **같은 객체의 민감 필드가 전부 열람**된다.

### (B) FreeMarker — OS 명령 실행 (RCE)

평가 여부 확인:
```
본문: ${7*7}
→ 49

본문: ${author.password}
→ dummy-password-1234
```

내장 유틸리티로 명령 실행:
```
본문: <#assign ex="freemarker.template.utility.Execute"?new()>${ex("whoami")}
→ (서버 OS 계정, 예: PC명\계정명)

본문: ${"freemarker.template.utility.Execute"?new()("whoami")}
→ (동일 — 한 줄로도 실행됨)
```
`?new()`가 `Execute` 클래스를 만들고, 그 인스턴스에 명령 문자열을 넘기면 **서버에서 OS 명령이 실행**된다. `whoami`를 임의 명령으로 바꾸면 파일 열람·다운로드·역방향 셸 등 추가 공격이 가능하다.

### (C) 결과
- (A) Thymeleaf: 작성자 비밀번호 등 넘겨준 엔티티의 모든 필드 노출. 
- (B) FreeMarker: 임의 OS 명령 실행(RCE). 서버 장악 가능.
- **공통**: 미리보기 입력에서 코드값 입력을 통해 누구나 공격을 시도할 수 있다.

---

## 3. 원인 분석

1. **입력을 템플릿으로 컴파일**: 사용자 본문을 `StringTemplateResolver`/`new Template(...)`로 엔진에 통째로 넘겼다. 입력값이 코드로 해석될 수 있다.
2. **신뢰 경계 위반**: 검증·치환 없이 사용자 입력값을 템플릿 엔진에 삽입했다.
3. **최소 데이터 원칙 부재**: 닉네임만 필요한데 비밀번호까지 담긴 엔티티를 변수로 넘겨, 표현식이 실행되면 곧바로 민감 정보 유출로 이어질 수 있다.
4. **엔진 안전 설정 미적용**: FreeMarker의 `?new()` 제한(`TemplateClassResolver.ALLOWS_NOTHING_RESOLVER`)을 켜지 않아 RCE 가 가능해진다. (Thymeleaf 의 경우 엔진 기본값으로 명령 실행 방지)

---

## 4. 패치 (안전 코드 + 차이점)

사용자 입력 값은 **데이터로만 다루도록** 처리한다. 미리보기가 꼭 필요하면, 허용한 서식 문자열만 단순 치환하고 나머지는 글자 그대로 남긴다. 템플릿 엔진에 입력을 컴파일시키지 않는 것이 근본 대책이다.

### 4-1. 템플릿 컴파일 제거 : 허용 목록 치환 (패치 1)

`secure/ssti/SecSstiPreviewService.java`
```java
// 허용하는 서식은 이 문자열 하나뿐 (허용 목록)
private static final String THYMELEAF_TOKEN = "[[${author.nickname}]]";
private static final String FREEMARKER_TOKEN = "${author.nickname}";

// 패치 2: 비밀번호가 담긴 User 엔티티 대신, 화면에 필요한 닉네임만 사용 (더미값)
private static final String AUTHOR_NICKNAME = "dummyUser";

public String renderThymeleaf(String content) {
    // 패치 1: 본문을 템플릿으로 컴파일하지 않고, 정해진 서식만 단순 문자열로 치환
    // 그 외의 ${...}, [[...]]는 실행되지 않고 입력한 글자 그대로 남음
    return content.replace(THYMELEAF_TOKEN, AUTHOR_NICKNAME);
}

public String renderFreemarker(String content) {
    // 패치 1: 위와 동일
    // 패치 3: FreeMarker 엔진 미사용 -> ?new()로 Execute 클래스를 생성할 경로 자체가 없음 (RCE 차단)
    return content.replace(FREEMARKER_TOKEN, AUTHOR_NICKNAME);
}
```

- `SpringTemplateEngine`·`Configuration` 같은 렌더링 엔진이 **아예 없다.** 평가할 엔진이 없으니 `[[${7*7}]]`도, `${...?new()}`도 평가되지 않는다.
- 허용한 토큰은 정확히 `[[${author.nickname}]]` / `${author.nickname}` 문자열 하나뿐이다. 그 외 표현식 형태의 입력은 **입력한 글자 그대로** 미리보기에 남는다.

### 4-2. 엔티티 대신 필요한 값만 (패치 2)

비밀번호·이메일·권한이 담긴 `User`를 넘기지 않고, 화면에 필요한 닉네임 문자열(`AUTHOR_NICKNAME`)만 쓴다. 치환할 값 자체에 민감 정보를 제거하여, 민감 정보 유출을 방지한다.

### 4-3. FreeMarker 엔진 미사용 (패치 3)

안전 버전은 FreeMarker `Configuration`을 만들지 않는다. `?new()`로 `Execute`를 생성할 진입점 자체가 사라져 RCE가 성립하지 않는다.

### 4-4. 패치 확인

같은 페이로드를 안전 서비스에 넣으면, 치환 대상 토큰만 바뀌고 나머지는 전부 글자 그대로 출력된다.

| 본문 입력 | 취약 (`vuln`) | 안전 (`secure`) |
|---|---|---|
| `[[${author.nickname}]]님의 글입니다.` | `dummyUser님의 글입니다.` | `dummyUser님의 글입니다.` |
| `[[${7*7}]]` | `49` | `[[${7*7}]]` |
| `[[${author.password}]]` | `dummy-password-1234` | `[[${author.password}]]` |
| `${7*7}` (FreeMarker) | `49` | `${7*7}`  |
| `${author.password}` | `dummy-password-1234` | `${author.password}`  |
| `${"...Execute"?new()("whoami")}` | **OS 명령 실행(RCE)** | `${"...Execute"?new()(...)}`  |

### 취약 vs 안전

| 구분 | 취약 (`vuln`) | 안전 (`secure`) |
|---|---|---|
| 본문 처리 | 템플릿 엔진으로 컴파일 | 허용 토큰만 문자열 치환 |
| 표현식 평가 | 실행됨 (`[[${7*7}]]`-> 49) | 평가 안 됨  |
| 템플릿 엔진 | Thymeleaf·FreeMarker 직접 생성 | 엔진 없음 |
| 넘기는 데이터 | `User` 엔티티 통째 | 닉네임 문자열만  |
| Thymeleaf 결과 | 엔티티 필드 노출(비밀번호 등) | 노출 없음 |
| FreeMarker 결과 | OS 명령 실행(RCE) | 실행 경로 없음 |
| 오류 처리 | 엔진 예외 원문 화면 노출 | 오류 경로 자체 없음 |

---

## 5. 대응 가이드 (OWASP / KISA)

1. **사용자 입력을 템플릿으로 컴파일하지 않는다** — 근본 대책. 입력은 템플릿 코드가 아니라 **값(데이터)**으로만 엔진에 전달한다. 템플릿은 개발자가 작성한 고정 파일로 두고, 사용자 값은 변수 바인딩으로 채운다. 입력을 템플릿 문자열로 받는 `StringTemplateResolver`·`new Template(입력)` 패턴을 피한다.
2. **서식 입력이 꼭 필요하면 허용 목록(Safelist)** — 자유로운 표현식 대신 미리 정한 서식 토큰만 단순 치환하거나, 로직리스(logic-less) 엔진(Mustache 등)을 쓴다. 블랙리스트 필터링(`${` 차단 등)은 우회된다.
3. **엔진의 샌드박스·클래스 접근 제한을 켠다** — 입력 기반 렌더링이 불가피하면 엔진 수준 방어를 적용한다. FreeMarker는 `TemplateClassResolver.ALLOWS_NOTHING_RESOLVER`로 `?new()`를 봉쇄하고, Velocity는 `SecureUberspector`를 적용하며, Thymeleaf는 표현식 제약 기본값을 유지한다.
4. **최소 데이터 노출** — 템플릿 컨텍스트에는 꼭 필요한 값만 넣는다. 엔티티·설정 객체·`Runtime` 같은 위험 객체를 통째로 바인딩하지 않는다.
5. **최소 권한 + 격리** — 애플리케이션을 낮은 권한 계정으로 실행하고, 컨테이너·시스템콜 제한으로 RCE 피해 범위를 줄인다.
6. **오류 메시지 최소화** — 템플릿 엔진 예외 원문을 사용자에게 노출하지 않는다. 내부 타입·차단 정책의 단서가 된다.
7. **심층 방어(WAF 등)** — 보조 수단일 뿐, 근본 대책은 "입력을 템플릿으로 컴파일하지 않는 것"임을 전제로 사용한다.

참조: OWASP Top 10 A05:2025 – Injection, OWASP Testing Guide "Testing for Server-Side Template Injection", PortSwigger Web Security Academy – Server-side template injection, KISA 『소프트웨어 개발보안 가이드』 입력 데이터 검증 및 표현 / 코드 삽입 항목.