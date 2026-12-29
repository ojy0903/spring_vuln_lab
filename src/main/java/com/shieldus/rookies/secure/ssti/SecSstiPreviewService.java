package com.shieldus.rookies.secure.ssti;

import org.springframework.stereotype.Service;

@Service
public class SecSstiPreviewService {

    // 허용하는 서식은 이 문자열 하나뿐 (허용 목록)
    private static final String THYMELEAF_TOKEN = "[[${author.nickname}]]";
    private static final String FREEMARKER_TOKEN = "${author.nickname}";

    // 패치 2: User 전체 엔티티 대신, 화면에 필요한 닉네임만 사용
    private static final String AUTHOR_NICKNAME = "dummyUser";

    // 1단계: Thymeleaf 서식
    public String renderThymeleaf(String content) {
        // 패치 1: 본문을 템플릿으로 컴파일하지 않고, 정해진 서식만 단순 문자열로 치환
        // 그 외의 ${...}, [[...]]는 실행되지 않고 입력한 글자 그대로 남음
        return content.replace(THYMELEAF_TOKEN, AUTHOR_NICKNAME);
    }

    // 2단계: FreeMarker 서식
    public String renderFreemarker(String content) {
        // 패치 1: 본문을 템플릿으로 컴파일하지 않고, 정해진 서식만 단순 문자열로 치환
        // 패치 3: FreeMarker 엔진 미사용 -> ?new()로 Execute 클래스를 생성할 경로 자체가 없음 (RCE 차단)
        return content.replace(FREEMARKER_TOKEN, AUTHOR_NICKNAME);
    }
}
