package io.github.yush1x.passkeybackend.config;

import java.util.Set;

import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.security.web.webauthn.api.Bytes;
import org.springframework.security.web.webauthn.api.CredentialRecord;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialRpEntity;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.management.PublicKeyCredentialUserEntityRepository;
import org.springframework.security.web.webauthn.management.RelyingPartyAuthenticationRequest;
import org.springframework.security.web.webauthn.management.RelyingPartyRegistrationRequest;
import org.springframework.security.web.webauthn.management.UserCredentialRepository;
import org.springframework.security.web.webauthn.management.Webauthn4JRelyingPartyOperations;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

public class JdbcWebAuthnOperations extends Webauthn4JRelyingPartyOperations {
    private final JdbcOperations jdbc;

    public JdbcWebAuthnOperations(PublicKeyCredentialUserEntityRepository users, UserCredentialRepository credentials,
            PublicKeyCredentialRpEntity relyingParty, String origin, JdbcOperations jdbc) {
        super(users, credentials, relyingParty, Set.of(origin));
        this.jdbc = jdbc;
    }

    @Override
    @Transactional(isolation = Isolation.REPEATABLE_READ)
    public CredentialRecord registerCredential(RelyingPartyRegistrationRequest request) {
        var id = request.getPublicKey().getCredential().getRawId();
        if (id == null) {
            throw new IllegalArgumentException("凭证缺少 ID");
        }
        // 1. 锁定凭证 ID 并检查重复，防止框架的 save 覆盖已有凭证。
        if (lockCredential(id)) {
            throw new DuplicateKeyException("Passkey 已存在");
        }
        // 2. 在持锁事务中交给框架验证并保存凭证。
        return super.registerCredential(request);
    }

    @Override
    @Transactional
    public PublicKeyCredentialUserEntity authenticate(RelyingPartyAuthenticationRequest request) {
        var id = request.getPublicKey().getRawId();
        // 1. 先锁定凭证行，让登录中的校验和写回与解绑串行执行。
        if (id == null || !lockCredential(id)) {
            throw new IllegalArgumentException("Passkey 不存在");
        }
        // 2. 交给框架验证签名，并在事务内写回签名计数和使用时间。
        return super.authenticate(request);
    }

    private boolean lockCredential(Bytes id) {
        if (id.toBase64UrlString().length() > 1000) {
            throw new IllegalArgumentException("Passkey ID 过长");
        }
        return !jdbc.queryForList("SELECT credential_id FROM user_credentials WHERE credential_id = ? FOR UPDATE",
                String.class, id.toBase64UrlString()).isEmpty();
    }
}
