package com.shieldus.rookies.common.dtos;

import com.shieldus.rookies.common.entity.Post;

public record PostDetailResponse(
        Long id,
        String title,
        String content,
        boolean secret,
        Long authorId,
        String authorNickname
) {
    public static PostDetailResponse from(Post post) {
        return new PostDetailResponse(
                post.getId(), post.getTitle(), post.getContent(), post.isSecret(),
                post.getAuthor().getId(), post.getAuthor().getNickname());
    }
}
