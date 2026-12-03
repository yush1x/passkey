package io.github.yush1x.passkeybackend.passkey;

import static io.github.yush1x.passkeybackend.config.SecurityConfig.CHALLENGE_TIMEOUT;

import java.time.Instant;
import java.util.Comparator;
import java.util.List;

import com.webauthn4j.converter.exception.DataConversionException;
import com.webauthn4j.verifier.exception.VerificationException;
import io.github.yush1x.passkeybackend.auth.PasskeyCreationOptions;
import io.github.yush1x.passkeybackend.auth.PasskeyStepUp;
import io.github.yush1x.passkeybackend.auth.PasskeyStepUp.Action;
import jakarta.servlet.http.HttpSession;
import org.springframework.dao.ConcurrencyFailureException;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.security.web.webauthn.api.AuthenticatorAttestationResponse;
import org.springframework.security.web.webauthn.api.CredentialRecord;
import org.springframework.security.web.webauthn.api.PublicKeyCredential;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialCreationOptions;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialDescriptor;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.management.ImmutableRelyingPartyRegistrationRequest;
import org.springframework.security.web.webauthn.management.PublicKeyCredentialUserEntityRepository;
import org.springframework.security.web.webauthn.management.RelyingPartyPublicKey;
import org.springframework.security.web.webauthn.management.UserCredentialRepository;
import org.springframework.security.web.webauthn.management.WebAuthnRelyingPartyOperations;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.util.WebUtils;

@Service
public class PasskeyService {
    private static final String PENDING_BINDING = PasskeyService.class.getName() + ".pending";

    private final PublicKeyCredentialUserEntityRepository users;
    private final UserCredentialRepository credentials;
    private final WebAuthnRelyingPartyOperations webAuthn;
    private final PasskeyCreationOptions creationOptions;
    private final JdbcOperations jdbc;
    private final PasskeyStepUp stepUp;

    public PasskeyService(PublicKeyCredentialUserEntityRepository users, UserCredentialRepository credentials,
            WebAuthnRelyingPartyOperations webAuthn, PasskeyCreationOptions creationOptions, JdbcOperations jdbc,
            PasskeyStepUp stepUp) {
        this.users = users;
        this.credentials = credentials;
        this.webAuthn = webAuthn;
        this.creationOptions = creationOptions;
        this.jdbc = jdbc;
        this.stepUp = stepUp;
    }

    public List<Passkey> list(String username) {
        return credentials.findByUserId(account(username).getId()).stream()
                .sorted(Comparator.comparing(CredentialRecord::getCreated))
                .map(Passkey::from)
                .toList();
    }

    public PasskeyStepUp.Options bindingStepUp(String username, HttpSession session) {
        return stepUp.start(account(username), Action.ADD_PASSKEY, "", session);
    }

    public PublicKeyCredentialCreationOptions options(String username, PasskeyStepUp.Proof proof, HttpSession session) {
        // 1. 确认用户持有账号已有的凭证，再允许开始注册另一把凭证。
        var user = account(username);
        String sessionId = session.getId();
        stepUp.verify(user, Action.ADD_PASSKEY, "", proof, session);

        // 2. 以当前账号作为新凭证的所有者，并让浏览器排除已绑定的凭证。
        var existing = credentials.findByUserId(user.getId()).stream()
                .map(credential -> PublicKeyCredentialDescriptor.builder().id(credential.getCredentialId())
                        .transports(credential.getTransports()).build())
                .toList();
        var options = creationOptions.forUser(user).excludeCredentials(existing).build();

        // 3. 将本次验证授权的创建参数暂存于原会话，只允许完成一次绑定。
        synchronized (WebUtils.getSessionMutex(session)) {
            session.setAttribute(PENDING_BINDING, new PendingBinding(options, sessionId, Instant.now().plus(CHALLENGE_TIMEOUT)));
        }
        return options;
    }

    public Passkey verify(String username, String label, PublicKeyCredential<AuthenticatorAttestationResponse> credential,
            HttpSession session) {
        // 1. 消费当前会话中属于该账号的绑定 Challenge。
        var options = consumeBinding(session, account(username));
        if (credential.getRawId() == null || credential.getResponse() == null
                || credential.getResponse().getAttestationObject() == null
                || credential.getResponse().getClientDataJSON() == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "绑定凭证不完整");
        }
        // 2. 使用服务端保存的注册参数校验凭证并绑定账号，设备名称只用于展示。
        try {
            var saved = webAuthn.registerCredential(new ImmutableRelyingPartyRegistrationRequest(options,
                    new RelyingPartyPublicKey(credential, label)));
            return Passkey.from(saved);
        } catch (DuplicateKeyException | ConcurrencyFailureException ex) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "凭证已存在或正在绑定", ex);
        } catch (VerificationException | DataConversionException | IllegalArgumentException ex) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Passkey 验证失败", ex);
        }
    }

    public PasskeyStepUp.Options deletionStepUp(String username, String id, HttpSession session) {
        var user = account(username);
        removableCredential(credentials.findByUserId(user.getId()), id);
        return stepUp.start(user, Action.REMOVE_PASSKEY, id, session);
    }

    @Transactional(isolation = Isolation.READ_COMMITTED)
    public void delete(String username, String id, PasskeyStepUp.Proof proof, HttpSession session) {
        var user = account(username);
        // 1. 锁住账号记录，跨会话串行处理同一账号的解绑。
        var locked = jdbc.queryForList("SELECT id FROM user_entities WHERE id = ? FOR UPDATE", String.class,
                user.getId().toBase64UrlString());
        if (locked.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "账号不存在");
        }
        // 2. 拿到锁后再读凭证列表，同时确认目标归属和剩余数量。
        var target = removableCredential(credentials.findByUserId(user.getId()), id);
        // 3. 要求保留的凭证确认此次解绑，并持有账号锁直到事务提交。
        if (proof == null) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "请先发起 Passkey 解绑验证");
        }
        stepUp.verify(user, Action.REMOVE_PASSKEY, id, proof, session);
        credentials.delete(target.getCredentialId());
    }

    private CredentialRecord removableCredential(List<CredentialRecord> owned, String id) {
        var target = owned.stream().filter(key -> key.getCredentialId().toBase64UrlString().equals(id))
                .findFirst().orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Passkey 不存在"));
        if (owned.size() == 1) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "必须保留至少一个 Passkey");
        }
        return target;
    }

    private PublicKeyCredentialUserEntity account(String username) {
        var user = users.findByUsername(username);
        if (user == null) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "账号不存在");
        }
        return user;
    }

    private PublicKeyCredentialCreationOptions consumeBinding(HttpSession session, PublicKeyCredentialUserEntity user) {
        if (session != null) {
            synchronized (WebUtils.getSessionMutex(session)) {
                var pending = (PendingBinding) session.getAttribute(PENDING_BINDING);
                if (pending != null && pending.sessionId().equals(session.getId())
                        && pending.options().getUser().getId().equals(user.getId())) {
                    // 同一个账号的绑定参数只能取用一次，后续校验失败也需要重新申请。
                    session.removeAttribute(PENDING_BINDING);
                    if (Instant.now().isBefore(pending.expiresAt())) {
                        return pending.options();
                    }
                }
            }
        }
        throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "绑定已过期，请重新开始");
    }

    private record PendingBinding(PublicKeyCredentialCreationOptions options, String sessionId, Instant expiresAt) {
    }

    public record Passkey(String id, String label, Instant created, Instant lastUsed, long signCount) {
        static Passkey from(CredentialRecord credential) {
            return new Passkey(credential.getCredentialId().toBase64UrlString(), credential.getLabel(),
                    credential.getCreated(), credential.getLastUsed(), credential.getSignatureCount());
        }
    }
}
