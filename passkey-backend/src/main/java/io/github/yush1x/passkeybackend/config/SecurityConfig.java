package io.github.yush1x.passkeybackend.config;

import java.time.Duration;

import jakarta.servlet.DispatcherType;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.security.config.ObjectPostProcessor;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;
import org.springframework.security.web.authentication.logout.HttpStatusReturningLogoutSuccessHandler;
import org.springframework.security.web.authentication.logout.LogoutFilter;
import org.springframework.security.web.authentication.session.SessionAuthenticationStrategy;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialRpEntity;
import org.springframework.security.web.webauthn.api.UserVerificationRequirement;
import org.springframework.security.web.webauthn.authentication.WebAuthnAuthenticationFilter;
import org.springframework.security.web.webauthn.jackson.WebauthnJacksonModule;
import org.springframework.security.web.webauthn.management.JdbcPublicKeyCredentialUserEntityRepository;
import org.springframework.security.web.webauthn.management.JdbcUserCredentialRepository;
import org.springframework.security.web.webauthn.management.PublicKeyCredentialUserEntityRepository;
import org.springframework.security.web.webauthn.management.UserCredentialRepository;
import org.springframework.security.web.webauthn.management.WebAuthnRelyingPartyOperations;
import org.springframework.web.util.HttpSessionMutexListener;

@Configuration
public class SecurityConfig {
    public static final Duration CHALLENGE_TIMEOUT = Duration.ofMinutes(5);

    @Bean
    @Order(1)
    SecurityFilterChain blockedWebAuthnRegistration(HttpSecurity http) {
        // 默认注册过滤器会在授权检查前签发注册参数，先拦截这些路由以落实已有账号的二次验证要求。
        return http.securityMatcher("/webauthn/register", "/webauthn/register/**")
                .csrf(csrf -> csrf.spa())
                .authorizeHttpRequests(auth -> auth.anyRequest().denyAll())
                .exceptionHandling(exceptions -> exceptions
                        .authenticationEntryPoint(new HttpStatusEntryPoint(HttpStatus.FORBIDDEN)))
                .build();
    }

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) {
        // SPA 从 Cookie 读取 CSRF Token，并在写请求的请求头中带上该值。
        return http
                .csrf(csrf -> csrf.spa())
                .sessionManagement(session -> session.sessionFixation(fixation -> fixation.changeSessionId()))
                .authorizeHttpRequests(auth -> auth
                        .dispatcherTypeMatchers(DispatcherType.ERROR).permitAll()
                        .requestMatchers("/api/register/options", "/api/register/finish",
                                "/webauthn/authenticate/options", "/login/webauthn").permitAll()
                        .requestMatchers("/api/me", "/api/passkeys", "/api/passkeys/**",
                                "/api/api-key", "/api/api-key/**").authenticated()
                        .anyRequest().denyAll())
                .exceptionHandling(exceptions -> exceptions
                        .authenticationEntryPoint(new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED)))
                .webAuthn(webAuthn -> webAuthn.disableDefaultRegistrationPage(true)
                        .withObjectPostProcessor(new ObjectPostProcessor<WebAuthnAuthenticationFilter>() {
                            @Override
                            public <T extends WebAuthnAuthenticationFilter> T postProcess(T filter) {
                                // 登录成功后轮换 Session ID 和 CSRF Token。
                                filter.setSessionAuthenticationStrategy(
                                        http.getSharedObject(SessionAuthenticationStrategy.class));
                                return filter;
                            }
                        }))
                .addFilterBefore(new LoginChallengeFilter(CHALLENGE_TIMEOUT), LogoutFilter.class)
                .logout(logout -> logout.logoutSuccessHandler(
                        new HttpStatusReturningLogoutSuccessHandler(HttpStatus.NO_CONTENT)))
                .build();
    }

    @Bean
    PublicKeyCredentialRpEntity relyingParty(@Value("${passkey.rp-id}") String rpId) {
        return PublicKeyCredentialRpEntity.builder().id(rpId).name("PassKey").build();
    }

    @Bean
    HttpSessionMutexListener httpSessionMutexListener() {
        // 为同一会话提供稳定的锁对象，供 Challenge 的生成和消费使用。
        return new HttpSessionMutexListener();
    }

    @Bean
    WebAuthnRelyingPartyOperations relyingPartyOperations(PublicKeyCredentialUserEntityRepository users,
            UserCredentialRepository credentials, PublicKeyCredentialRpEntity relyingParty,
            @Value("${passkey.origin}") String origin, JdbcOperations jdbc) {
        var operations = new JdbcWebAuthnOperations(users, credentials, relyingParty, origin, jdbc);
        operations.setCustomizeRequestOptions(options -> options.timeout(CHALLENGE_TIMEOUT)
                .userVerification(UserVerificationRequirement.REQUIRED));
        return operations;
    }

    @Bean
    PublicKeyCredentialUserEntityRepository passkeyUsers(JdbcOperations jdbc) {
        return new JdbcPublicKeyCredentialUserEntityRepository(jdbc);
    }

    @Bean
    UserCredentialRepository passkeyCredentials(JdbcOperations jdbc) {
        return new JdbcUserCredentialRepository(jdbc);
    }

    @Bean
    UserDetailsService userDetailsService(PublicKeyCredentialUserEntityRepository users) {
        return username -> {
            var user = users.findByUsername(username);
            if (user == null) {
                throw new UsernameNotFoundException("账号不存在");
            }
            // Spring Security 在验证 Passkey 成功后将它作为登录用户。
            return User.withUsername(user.getName()).password("{disabled}").roles("USER").build();
        };
    }

    @Bean
    WebauthnJacksonModule webauthnJacksonModule() {
        return new WebauthnJacksonModule();
    }
}
