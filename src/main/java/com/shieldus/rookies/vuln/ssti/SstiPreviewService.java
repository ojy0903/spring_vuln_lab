package com.shieldus.rookies.vuln.ssti;

import com.shieldus.rookies.common.entity.User;
import com.shieldus.rookies.common.entity.enums.UserRole;
import freemarker.template.Configuration;
import freemarker.template.Template;
import freemarker.template.TemplateException;
import freemarker.template.TemplateExceptionHandler;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;
import org.thymeleaf.context.Context;
import org.thymeleaf.spring6.SpringTemplateEngine;
import org.thymeleaf.templateresolver.StringTemplateResolver;

import java.io.IOException;
import java.io.StringWriter;
import java.util.Map;

@Profile("local")
@Service
public class SstiPreviewService {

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

    // 미리보기용 가상 수신자 (더미값)
    private static User sampleAuthor() {
        return User.builder()
                .username("dummyUser")
                .password("dummy-password-1234")
                .nickname("dummyUser")
                .email("dummyUser@example.com")
                .role(UserRole.USER)
                .coin(1000)
                .build();
    }
}