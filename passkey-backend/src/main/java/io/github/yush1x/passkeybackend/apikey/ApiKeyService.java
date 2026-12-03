package io.github.yush1x.passkeybackend.apikey;

import java.time.Instant;

import io.github.yush1x.passkeybackend.auth.PasskeyStepUp;
import io.github.yush1x.passkeybackend.auth.PasskeyStepUp.Action;
import jakarta.servlet.http.HttpSession;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.management.PublicKeyCredentialUserEntityRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
class ApiKeyService {
    private static final String SELECT_KEY = """
            SELECT ciphertext, nonce, last_four, version, updated_at FROM api_keys WHERE user_entity_user_id = ?""";
    private final JdbcOperations jdbc;
    private final PublicKeyCredentialUserEntityRepository users;
    private final ApiKeyEncryption encryption;
    private final PasskeyStepUp stepUp;

    ApiKeyService(JdbcOperations jdbc, PublicKeyCredentialUserEntityRepository users,
            ApiKeyEncryption encryption, PasskeyStepUp stepUp) {
        this.jdbc = jdbc;
        this.users = users;
        this.encryption = encryption;
        this.stepUp = stepUp;
    }

    Summary summary(String username) {
        var key = findKey(account(username).getId().toBase64UrlString(), false);
        return key == null ? new Summary(null, null) : key.summary();
    }

    @Transactional
    public Created create(String username, PasskeyStepUp.Proof proof, HttpSession session) {
        var account = account(username);
        String accountId = account.getId().toBase64UrlString();
        // 1. 创建成功会返回明文，必须先验证当前账号的 Passkey。
        stepUp.verify(account, Action.CREATE_API_KEY, "", proof, session);
        // 2. 通过验证后才生成密钥，数据库仅保存加密后的内容。
        String plaintext = encryption.generate();
        var initial = encryption.encrypt(accountId, plaintext);
        // 3. 由主键保证只有一个请求能创建成功，重复请求无法覆盖密钥或取得明文。
        try {
            jdbc.update("""
                    INSERT INTO api_keys (user_entity_user_id, ciphertext, nonce, last_four) VALUES (?, ?, ?, ?)
                    """, accountId, initial.ciphertext(), initial.nonce(), initial.lastFour());
        } catch (DuplicateKeyException ex) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "API Key 已创建", ex);
        }
        var summary = requireKey(accountId, false).summary();
        return new Created(plaintext, summary.maskedKey(), summary.updatedAt());
    }

    PasskeyStepUp.Options options(String username, Action action, HttpSession session) {
        var account = account(username);
        if (action == Action.CREATE_API_KEY) {
            return stepUp.start(account, action, "", session); // 首次创建时没有可绑定的密钥版本。
        }
        var key = requireKey(account.getId().toBase64UrlString(), false);
        return stepUp.start(account, action, Long.toString(key.version()), session);
    }

    @Transactional(isolation = Isolation.READ_COMMITTED)
    public String reveal(String username, PasskeyStepUp.Proof proof, HttpSession session) {
        var account = account(username);
        String accountId = account.getId().toBase64UrlString();
        // 1. 持锁确认验证绑定的 Key 版本，防止验证期间另一请求重置 Key。
        var key = requireKey(accountId, true);
        stepUp.verify(account, Action.REVEAL_API_KEY, Long.toString(key.version()), proof, session);
        // 2. 校验通过后仅解密本次要查看的 Key。
        return encryption.reveal(accountId, key.nonce(), key.ciphertext());
    }

    @Transactional(isolation = Isolation.READ_COMMITTED)
    public Summary reset(String username, PasskeyStepUp.Proof proof, HttpSession session) {
        var account = account(username);
        String accountId = account.getId().toBase64UrlString();
        // 1. 持锁校验本次重置，保证同一版本上的并发重置最多成功一次。
        var previous = requireKey(accountId, true);
        stepUp.verify(account, Action.RESET_API_KEY, Long.toString(previous.version()), proof, session);
        // 2. 原子替换密文和脱敏信息，并使旧版本上尚未使用的 Challenge 失效。
        var next = encryption.encrypt(accountId, encryption.generate());
        jdbc.update("""
                UPDATE api_keys SET ciphertext = ?, nonce = ?, last_four = ?, version = version + 1,
                    updated_at = CURRENT_TIMESTAMP(6) WHERE user_entity_user_id = ?
                """, next.ciphertext(), next.nonce(), next.lastFour(), accountId);
        return requireKey(accountId, false).summary();
    }

    private StoredKey requireKey(String accountId, boolean lock) {
        var key = findKey(accountId, lock);
        if (key == null) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "请先创建 API Key");
        }
        return key;
    }

    private StoredKey findKey(String accountId, boolean lock) {
        return jdbc.query(SELECT_KEY + (lock ? " FOR UPDATE" : ""), rs -> rs.next()
                ? new StoredKey(rs.getBytes("ciphertext"), rs.getBytes("nonce"), rs.getString("last_four"),
                        rs.getLong("version"), rs.getTimestamp("updated_at").toInstant()) : null, accountId);
    }

    private PublicKeyCredentialUserEntity account(String username) {
        var user = users.findByUsername(username);
        if (user == null) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "账号不存在");
        }
        return user;
    }

    record Summary(String maskedKey, Instant updatedAt) {
    }

    record Created(String key, String maskedKey, Instant updatedAt) {
    }

    private record StoredKey(byte[] ciphertext, byte[] nonce, String lastFour, long version, Instant updatedAt) {
        Summary summary() {
            return new Summary("sk-****" + lastFour, updatedAt);
        }
    }
}
