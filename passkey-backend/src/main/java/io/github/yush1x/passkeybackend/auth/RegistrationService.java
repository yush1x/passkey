package io.github.yush1x.passkeybackend.auth;

import static io.github.yush1x.passkeybackend.config.SecurityConfig.CHALLENGE_TIMEOUT;

import java.time.Instant;

import com.webauthn4j.converter.exception.DataConversionException;
import com.webauthn4j.verifier.exception.VerificationException;
import jakarta.servlet.http.HttpSession;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.HttpStatus;
import org.springframework.security.web.webauthn.api.AuthenticatorAttestationResponse;
import org.springframework.security.web.webauthn.api.Bytes;
import org.springframework.security.web.webauthn.api.ImmutablePublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.api.PublicKeyCredential;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialCreationOptions;
import org.springframework.security.web.webauthn.management.ImmutableRelyingPartyRegistrationRequest;
import org.springframework.security.web.webauthn.management.PublicKeyCredentialUserEntityRepository;
import org.springframework.security.web.webauthn.management.RelyingPartyPublicKey;
import org.springframework.security.web.webauthn.management.WebAuthnRelyingPartyOperations;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.util.WebUtils;

@Service
public class RegistrationService {
    private static final String PENDING_REGISTRATION = RegistrationService.class.getName() + ".pending";

    private final PublicKeyCredentialUserEntityRepository users;
    private final WebAuthnRelyingPartyOperations webAuthn;
    private final PasskeyCreationOptions creationOptions;

    public RegistrationService(PublicKeyCredentialUserEntityRepository users, WebAuthnRelyingPartyOperations webAuthn,
            PasskeyCreationOptions creationOptions) {
        this.users = users;
        this.webAuthn = webAuthn;
        this.creationOptions = creationOptions;
    }

    public PublicKeyCredentialCreationOptions start(String username, HttpSession session) {
        // 1. 检查用户名是否已占用，再为待注册账号分配 WebAuthn 用户 ID。
        if (users.findByUsername(username) != null) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "用户名已存在");
        }
        var user = ImmutablePublicKeyCredentialUserEntity.builder()
                .id(Bytes.random()).name(username).displayName(username).build();
        var options = creationOptions.forUser(user).build();

        // 2. 将待注册账号和 Challenge 放进同一个会话，用户取消时不会留下空账号。
        synchronized (WebUtils.getSessionMutex(session)) {
            session.setAttribute(PENDING_REGISTRATION, new PendingRegistration(options, Instant.now().plus(CHALLENGE_TIMEOUT)));
        }
        return options;
    }

    @Transactional(isolation = Isolation.REPEATABLE_READ)
    public void finish(PublicKeyCredential<AuthenticatorAttestationResponse> credential, HttpSession session) {
        // 1. 从当前会话消费 Challenge，并检查凭证是否具备 WebAuthn 校验所需的数据。
        var options = consumeOptions(session);
        if (credential.getRawId() == null || credential.getResponse() == null
                || credential.getResponse().getAttestationObject() == null
                || credential.getResponse().getClientDataJSON() == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "注册凭证不完整");
        }
        // 2. 先插入账号供凭证外键引用，再由框架验证并保存首把凭证，两次写入在同一事务中。
        try {
            users.save(options.getUser());
            webAuthn.registerCredential(new ImmutableRelyingPartyRegistrationRequest(options,
                    new RelyingPartyPublicKey(credential, "首个 Passkey")));
        } catch (DuplicateKeyException ex) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "用户名或凭证已存在", ex);
        } catch (VerificationException | DataConversionException | IllegalArgumentException ex) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Passkey 注册验证失败", ex);
        }
    }

    private PublicKeyCredentialCreationOptions consumeOptions(HttpSession session) {
        if (session != null) {
            synchronized (WebUtils.getSessionMutex(session)) {
                var pending = (PendingRegistration) session.getAttribute(PENDING_REGISTRATION);
                // 取出后立即删除，校验失败也需要重新申请 Challenge。
                session.removeAttribute(PENDING_REGISTRATION);
                if (pending != null && Instant.now().isBefore(pending.expiresAt())) {
                    return pending.options();
                }
            }
        }
        throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "注册已过期，请重新开始");
    }

    private record PendingRegistration(PublicKeyCredentialCreationOptions options, Instant expiresAt) {
    }
}
