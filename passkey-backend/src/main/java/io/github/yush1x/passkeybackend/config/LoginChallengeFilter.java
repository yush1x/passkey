package io.github.yush1x.passkeybackend.config;

import java.io.IOException;
import java.time.Duration;
import java.time.Instant;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpMethod;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.util.WebUtils;

final class LoginChallengeFilter extends OncePerRequestFilter {
    private static final String LOGIN_EXPIRES_AT = LoginChallengeFilter.class.getName() + ".expiresAt";

    private final Duration timeout;
    private static final PathPatternRequestMatcher OPTIONS =
            PathPatternRequestMatcher.pathPattern(HttpMethod.POST, "/webauthn/authenticate/options");
    private static final PathPatternRequestMatcher FINISH =
            PathPatternRequestMatcher.pathPattern(HttpMethod.POST, "/login/webauthn");

    LoginChallengeFilter(Duration timeout) {
        this.timeout = timeout;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        boolean startsLogin = OPTIONS.matches(request);
        if (!startsLogin && !FINISH.matches(request)) {
            chain.doFilter(request, response);
            return;
        }
        // 1. 只有获取登录参数的请求可以创建会话，提交断言必须使用原会话。
        var session = request.getSession(startsLogin);
        if (session == null) {
            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            return;
        }
        // 2. 串行处理同一会话里的两类请求，使过期时间和框架保存的 Challenge 对应。
        synchronized (WebUtils.getSessionMutex(session)) {
            if (startsLogin) {
                session.setAttribute(LOGIN_EXPIRES_AT, Instant.now().plus(timeout));
            } else {
                var expiresAt = (Instant) session.getAttribute(LOGIN_EXPIRES_AT);
                // 先消费过期标记，断言校验失败后也必须重新获取登录参数。
                session.removeAttribute(LOGIN_EXPIRES_AT);
                if (expiresAt == null || !Instant.now().isBefore(expiresAt)) {
                    response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
                    return;
                }
            }
            chain.doFilter(request, response);
        }
    }
}
