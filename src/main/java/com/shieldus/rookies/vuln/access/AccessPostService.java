package com.shieldus.rookies.vuln.access;

import com.shieldus.rookies.common.dtos.PostDetailResponse;
import com.shieldus.rookies.common.entity.Post;
import com.shieldus.rookies.common.repository.PostRepository;
import com.shieldus.rookies.common.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Profile("local")
@Service
@RequiredArgsConstructor
public class AccessPostService {

    private final PostRepository postRepository;
    private final UserRepository userRepository;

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

    @Transactional
    public void create(Long loginUserId, String title, String content, boolean secret) {
        Post post = Post.builder()
                .title(title)
                .content(content)
                .author(userRepository.getReferenceById(loginUserId))
                .secret(secret)
                .build();

        postRepository.save(post);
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
}
