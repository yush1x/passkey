package io.github.yush1x.passkeybackend.auth;

import static io.github.yush1x.passkeybackend.config.SecurityConfig.CHALLENGE_TIMEOUT;

import java.time.Instant;
import java.util.UUID;

import com.webauthn4j.converter.exception.DataConversionException;
import com.webauthn4j.verifier.exception.VerificationException;
import jakarta.servlet.http.HttpSession;
import jakarta.validation.constraints.NotNull;
import org.springframework.http.HttpStatus;
import org.springframework.security.web.webauthn.api.AuthenticatorAssertionResponse;
import org.springframework.security.web.webauthn.api.PublicKeyCredential;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialDescriptor;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialRequestOptions;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialRpEntity;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.api.UserVerificationRequirement;
import org.springframework.security.web.webauthn.management.RelyingPartyAuthenticationRequest;
import org.springframework.security.web.webauthn.management.UserCredentialRepository;
import org.springframework.security.web.webauthn.management.WebAuthnRelyingPartyOperations;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.util.WebUtils;

@Service
public class PasskeyStepUp {
    private static final String PENDING = PasskeyStepUp.class.getName() + ".pending";
    private final UserCredentialRepository credentials;
    private final WebAuthnRelyingPartyOperations webAuthn;
    private final PublicKeyCredentialRpEntity relyingParty;

    public PasskeyStepUp(UserCredentialRepository credentials, WebAuthnRelyingPartyOperations webAuthn,
            PublicKeyCredentialRpEntity relyingParty) {
        this.credentials = credentials;
        this.webAuthn = webAuthn;
        this.relyingParty = relyingParty;
    }

    public Options start(PublicKeyCredentialUserEntity user, Action action, String target, HttpSession session) {
        // 1. 只允许当前账号已有的凭证参与验证。解绑时要求使用另一把准备保留的凭证。
        var allowed = credentials.findByUserId(user.getId()).stream()
                .filter(key -> action != Action.REMOVE_PASSKEY || !key.getCredentialId().toBase64UrlString().equals(target))
                .map(key -> PublicKeyCredentialDescriptor.builder().id(key.getCredentialId())
                        .transports(key.getTransports()).build())
                .toList();
        if (allowed.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "没有可用于二次验证的 Passkey");
        }
        var result = new Options(UUID.randomUUID(), PublicKeyCredentialRequestOptions.builder().rpId(relyingParty.getId())
                .timeout(CHALLENGE_TIMEOUT).userVerification(UserVerificationRequirement.REQUIRED)
                .allowCredentials(allowed).build());
        // 2. 在本会话中将 Challenge 绑定到账号和操作目标，新请求会替换上一次待验证操作。
        synchronized (WebUtils.getSessionMutex(session)) {
            session.setAttribute(PENDING, new Pending(result, user.getId().toBase64UrlString(), session.getId(),
                    action, target, Instant.now().plus(CHALLENGE_TIMEOUT)));
        }
        return result;
    }

    public void verify(PublicKeyCredentialUserEntity user, Action action, String target, Proof proof, HttpSession session) {
        // 1. 验证断言前消费 Challenge，使失败、重放或并发提交都无法重复使用它。
        var pending = consume(proof.challengeId(), session);
        if (!pending.accountId().equals(user.getId().toBase64UrlString()) || pending.action() != action
                || !pending.target().equals(target)) {
            throw denied();
        }
        var credential = proof.assertion();
        var response = credential.getResponse();
        var options = pending.options().publicKey();
        if (response == null || response.getAuthenticatorData() == null || response.getClientDataJSON() == null
                || response.getSignature() == null || options.getAllowCredentials().stream()
                        .noneMatch(key -> key.getId().equals(credential.getRawId()))) {
            throw denied();
        }
        // 2. 复用登录的签名校验和凭证行锁，确保被解绑的凭证无法继续用于确认操作。
        try {
            var owner = webAuthn.authenticate(new RelyingPartyAuthenticationRequest(options, credential));
            if (!owner.getId().equals(user.getId())) {
                throw denied();
            }
        } catch (VerificationException | DataConversionException | IllegalArgumentException ex) {
            throw denied();
        }
    }

    private Pending consume(UUID challengeId, HttpSession session) {
        if (session != null) {
            synchronized (WebUtils.getSessionMutex(session)) {
                var pending = (Pending) session.getAttribute(PENDING);
                if (pending != null && pending.options().challengeId().equals(challengeId)) {
                    session.removeAttribute(PENDING);
                    if (pending.sessionId().equals(session.getId()) && Instant.now().isBefore(pending.expiresAt())) {
                        return pending;
                    }
                }
            }
        }
        throw denied();
    }

    private static ResponseStatusException denied() {
        return new ResponseStatusException(HttpStatus.FORBIDDEN, "Passkey 二次验证失败，请重新开始");
    }

    public enum Action { CREATE_API_KEY, REVEAL_API_KEY, RESET_API_KEY, ADD_PASSKEY, REMOVE_PASSKEY }

    public record Options(UUID challengeId, PublicKeyCredentialRequestOptions publicKey) {
    }

    public record Proof(@NotNull UUID challengeId,
            @NotNull PublicKeyCredential<AuthenticatorAssertionResponse> assertion) {
    }

    private record Pending(Options options, String accountId, String sessionId, Action action, String target,
            Instant expiresAt) {
    }
}
