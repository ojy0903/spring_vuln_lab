package com.shieldus.rookies.vuln.ssti;

import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;

import java.util.Set;

@Profile("local")
@Controller
@RequiredArgsConstructor
@RequestMapping("/vuln/ssti")
public class SstiPageController {

    private static final String DEFAULT_TITLE = "첫 글입니다";
    // Thymeleaf 서식: [[${...}]]
    private static final String DEFAULT_TH_CONTENT = "[[${author.nickname}]]님의 글입니다.\n\n여기에 내용을 작성하세요.";
    // FreeMarker 서식: ${...}
    private static final String DEFAULT_FM_CONTENT = "${author.nickname}님의 글입니다.\n\n여기에 내용을 작성하세요.";

    // 실습 안전장치: /vuln/**는 CSRF가 꺼져 있으므로 localhost:8080, 127.0.0.1:8080 만 허용
    private static final Set<String> ALLOWED_ORIGINS = Set.of("http://localhost:8080", "http://127.0.0.1:8080");

    private final SstiPreviewService vulnPreviewService;

    @GetMapping // 게시글 작성 화면
    public String form(Model model) {
        fillDefaults(model);
        return "vuln/ssti";
    }

    @PostMapping("/thymeleaf") // Thymeleaf 미리보기
    public String previewThymeleaf(@RequestParam String title, @RequestParam String content,
                                   @RequestHeader(value = "Origin", required = false) String origin,
                                   Model model) {
        checkOrigin(origin);
        fillDefaults(model);
        model.addAttribute("thTitle", title);
        model.addAttribute("thContent", content);
        try {
            model.addAttribute("thPreview", vulnPreviewService.renderThymeleaf(content));
        } catch (Exception e) {
            model.addAttribute("thError", rootMessage(e));
        }
        return "vuln/ssti";
    }

    @PostMapping("/freemarker") // FreeMarker 미리보기
    public String previewFreemarker(@RequestParam String title, @RequestParam String content,
                                    @RequestHeader(value = "Origin", required = false) String origin,
                                    Model model) {
        checkOrigin(origin);
        fillDefaults(model);
        model.addAttribute("fmTitle", title);
        model.addAttribute("fmContent", content);
        try {
            model.addAttribute("fmPreview", vulnPreviewService.renderFreemarker(content));
        } catch (Exception e) {
            model.addAttribute("fmError", rootMessage(e));
        }
        return "vuln/ssti";
    }

    private void fillDefaults(Model model) {
        model.addAttribute("thTitle", DEFAULT_TITLE);
        model.addAttribute("thContent", DEFAULT_TH_CONTENT);
        model.addAttribute("fmTitle", DEFAULT_TITLE);
        model.addAttribute("fmContent", DEFAULT_FM_CONTENT);
    }

    private void checkOrigin(String origin) {
        if (origin != null && !ALLOWED_ORIGINS.contains(origin)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        }
    }

    private String rootMessage(Throwable e) {
        while (e.getCause() != null) {
            e = e.getCause();
        }
        return e.getClass().getSimpleName() + ": " + e.getMessage();
    }
}