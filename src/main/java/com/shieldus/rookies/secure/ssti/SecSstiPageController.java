package com.shieldus.rookies.secure.ssti;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;

@Controller
@RequiredArgsConstructor
@RequestMapping("/secure/ssti")
public class SecSstiPageController {

    private static final String DEFAULT_TITLE = "첫 글입니다";
    // Thymeleaf 서식: [[${...}]]
    private static final String DEFAULT_TH_CONTENT = "[[${author.nickname}]]님의 글입니다.\n\n여기에 내용을 작성하세요.";
    // FreeMarker 서식: ${...}
    private static final String DEFAULT_FM_CONTENT = "${author.nickname}님의 글입니다.\n\n여기에 내용을 작성하세요.";

    private final SecSstiPreviewService secPreviewService;

    @GetMapping // 게시글 작성 화면
    public String form(Model model) {
        fillDefaults(model);
        return "secure/ssti";
    }

    @PostMapping("/thymeleaf") // Thymeleaf 서식 미리보기
    public String previewThymeleaf(@RequestParam String title, @RequestParam String content, Model model) {
        fillDefaults(model);
        model.addAttribute("thTitle", title);
        model.addAttribute("thContent", content);
        // 템플릿 컴파일이 없으므로 템플릿 오류도 발생하지 않음 -> 오류 메시지 노출 경로 제거
        model.addAttribute("thPreview", secPreviewService.renderThymeleaf(content));
        return "secure/ssti";
    }

    @PostMapping("/freemarker") // FreeMarker 서식 미리보기
    public String previewFreemarker(@RequestParam String title, @RequestParam String content, Model model) {
        fillDefaults(model);
        model.addAttribute("fmTitle", title);
        model.addAttribute("fmContent", content);
        model.addAttribute("fmPreview", secPreviewService.renderFreemarker(content));
        return "secure/ssti";
    }

    private void fillDefaults(Model model) {
        model.addAttribute("thTitle", DEFAULT_TITLE);
        model.addAttribute("thContent", DEFAULT_TH_CONTENT);
        model.addAttribute("fmTitle", DEFAULT_TITLE);
        model.addAttribute("fmContent", DEFAULT_FM_CONTENT);
    }
}