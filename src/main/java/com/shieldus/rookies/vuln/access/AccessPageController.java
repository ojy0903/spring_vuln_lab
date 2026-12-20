package com.shieldus.rookies.vuln.access;

import com.shieldus.rookies.common.entity.enums.UserRole;
import com.shieldus.rookies.vuln.auth.LoginUser;
import com.shieldus.rookies.vuln.auth.LoginUserResolver;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;

@Profile("local")
@Controller
@RequiredArgsConstructor
@RequestMapping("/vuln/access")
public class AccessPageController {

    private static final String REDIRECT_LOGIN = "redirect:/vuln/auth/login";

    private final AccessPostService postService;
    private final AccessAdminService adminService;
    private final LoginUserResolver loginUserResolver;

    @GetMapping // 게시글 목록 + 글쓰기
    public String list(HttpServletRequest request, Model model) {
        LoginUser loginUser = loginUserOrNull(request);
        if (loginUser == null) {
            return REDIRECT_LOGIN;
        }
        model.addAttribute("loginUser", loginUser);
        model.addAttribute("posts", postService.findVisiblePosts(loginUser.id()));
        return "vuln/access";
    }

    @PostMapping("/posts")
    public String create(@RequestParam String title, @RequestParam String content,
                         @RequestParam(defaultValue = "false") boolean secret,
                         HttpServletRequest request) {
        LoginUser loginUser = loginUserOrNull(request);

        if (loginUser == null) {
            return REDIRECT_LOGIN;
        }

        postService.create(loginUser.id(), title, content, secret);
        return "redirect:/vuln/access";
    }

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

    @GetMapping("/posts/{id}/edit")
    public String editForm(@PathVariable Long id, HttpServletRequest request, Model model) {
        LoginUser loginUser = loginUserOrNull(request);
        if (loginUser == null) {
            return REDIRECT_LOGIN;
        }
        // 취약점 2: 게시글 수정 화면도 작성자 확인 없이 접근 가능
        model.addAttribute("post", postService.findById(id));
        return "vuln/access-edit";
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

    @PostMapping("/posts/{id}/delete")
    public String delete(@PathVariable Long id, HttpServletRequest request) {
        LoginUser loginUser = loginUserOrNull(request);
        if (loginUser == null) {
            return REDIRECT_LOGIN;
        }
        // 취약점 2: 로그인 사용자가 작성자인지 확인하지 않고 게시글 삭제
        postService.delete(id);
        return "redirect:/vuln/access";
    }

    @GetMapping("/admin")
    public String admin(HttpServletRequest request, Model model) {
        LoginUser loginUser = loginUserOrNull(request);
        if (loginUser == null) {
            return REDIRECT_LOGIN;
        }

        // 취약점 3: 로그인 여부만 확인, role이 ADMIN인지는 확인 X
        model.addAttribute("loginUser", loginUser);
        model.addAttribute("users", adminService.findAllUsers());
        return "vuln/access-admin";
    }

    @PostMapping("/admin/users/{id}/role")
    public String changeRole(@PathVariable Long id, @RequestParam UserRole role,
                             HttpServletRequest request) {
        LoginUser loginUser = loginUserOrNull(request);
        if (loginUser == null) {
            return REDIRECT_LOGIN;
        }
        // 취약점 3: 일반 회원도 ADMIN으로 권한 변경 실행 가능
        adminService.changeRole(id, role);
        return "redirect:/vuln/access/admin";
    }

    private LoginUser loginUserOrNull(HttpServletRequest request) {
        return loginUserResolver.resolve(request).orElse(null);
    }
}
