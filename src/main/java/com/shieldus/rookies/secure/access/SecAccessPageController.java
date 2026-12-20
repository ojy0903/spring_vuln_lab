package com.shieldus.rookies.secure.access;

import com.shieldus.rookies.common.dtos.UserResponse;
import com.shieldus.rookies.common.entity.enums.UserRole;
import com.shieldus.rookies.secure.auth.SecAuthService;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;

@Controller
@RequiredArgsConstructor
@RequestMapping("/secure/access")
public class SecAccessPageController {

    // 로그인 확인은 SecurityConfig 에서 처리
    // 비로그인 요청은 컨트롤러에 도달하기 전에 로그인 페이지로 이동

    private final SecAccessPostService postService;
    private final SecAccessAdminService adminService;
    private final SecAuthService authService;

    @GetMapping // 목록 + 글쓰기
    public String list(Authentication authentication, Model model) {
        UserResponse loginUser = authService.findMyInfo(authentication.getName());
        model.addAttribute("loginUser", loginUser);
        model.addAttribute("posts", postService.findVisiblePosts(loginUser.id()));
        return "secure/access";
    }

    @PostMapping("/posts")
    public String create(@RequestParam String title, @RequestParam String content,
                         @RequestParam(defaultValue = "false") boolean secret,
                         Authentication authentication) {
        postService.create(authentication.getName(), title, content, secret);
        return "redirect:/secure/access";
    }

    @GetMapping("/posts/{id}")
    public String detail(@PathVariable Long id, Authentication authentication, Model model) {
        // 패치 1: 요청자를 함께 넘겨 서비스에서 게시글 열람 권한 확인
        model.addAttribute("loginUser", authService.findMyInfo(authentication.getName()));
        model.addAttribute("post", postService.findReadable(id, authentication.getName()));
        return "secure/access-post";
    }

    @GetMapping("/posts/{id}/edit")
    public String editForm(@PathVariable Long id, Authentication authentication, Model model) {
        // 패치 2: 수정 화면도 작성자만 허용 (URL 직접 입력하여 접근 시 403/404)
        model.addAttribute("post", postService.findEditable(id, authentication.getName()));
        return "secure/access-edit";
    }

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

    // 패치 3-1: /secure/access/admin/** 은 SecurityConfig에서 hasRole("ADMIN")으로 차단
    // 패치 3-2: adminService 자체도 @PreAuthorize로 ADMIN만 실행 허용 제한
    @GetMapping("/admin")
    public String admin(Authentication authentication, Model model) {
        model.addAttribute("loginUser", authService.findMyInfo(authentication.getName()));
        model.addAttribute("users", adminService.findAllUsers());
        return "secure/access-admin";
    }

    @PostMapping("/admin/users/{id}/role")
    public String changeRole(@PathVariable Long id, @RequestParam UserRole role) {
        adminService.changeRole(id, role);
        return "redirect:/secure/access/admin";
    }
}
