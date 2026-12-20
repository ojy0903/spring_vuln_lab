package com.shieldus.rookies.secure.access;

import com.shieldus.rookies.common.dtos.PostDetailResponse;
import com.shieldus.rookies.common.entity.Post;
import com.shieldus.rookies.common.repository.PostRepository;
import com.shieldus.rookies.common.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.util.List;

@Service
@RequiredArgsConstructor
public class SecAccessPostService {

    private final PostRepository postRepository;
    private final UserRepository userRepository;

    // 게시글 목록: 공개글 + 내 글만 조회 가능
    @Transactional(readOnly = true)
    public List<PostDetailResponse> findVisiblePosts(Long loginUserId) {
        return postRepository.findVisiblePosts(loginUserId).stream()
                .map(PostDetailResponse::from)
                .toList();
    }

    // 패치 1: 요청자를 받아 열람 권한 확인, 남의 비밀글은 404
    @Transactional(readOnly = true)
    public PostDetailResponse findReadable(Long postId, String username) {
        return PostDetailResponse.from(getReadablePost(postId, username));
    }

    // 패치 2: 수정 화면도 작성자 본인만 허용
    @Transactional(readOnly = true)
    public PostDetailResponse findEditable(Long postId, String username) {
        return PostDetailResponse.from(getOwnedPost(postId, username));
    }

    @Transactional
    public void create(String username, String title, String content, boolean secret) {
        Post post = Post.builder()
                .title(title)
                .content(content)
                .author(userRepository.findByUsername(username).orElseThrow())
                .secret(secret)
                .build();

        postRepository.save(post);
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

    // 읽을 수 있는 글 중에서 작성자 본인 글만 반환
    private Post getOwnedPost(Long postId, String username) {
        Post post = getReadablePost(postId, username);
        if (!isAuthor(post, username)) {
            // 남의 공개글은 이미 볼 수 있는 글이므로 숨길 필요 없이 403
            throw new AccessDeniedException("작성자만 수정·삭제할 수 있습니다.");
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
}
