package io.github.yush1x.passkeybackend.apikey;

import static java.nio.charset.StandardCharsets.US_ASCII;

import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

@Component
class ApiKeyEncryption {
    private final SecureRandom random = new SecureRandom();
    private final SecretKeySpec encryptionKey;

    ApiKeyEncryption(@Value("${api-key.encryption-key}") String configuredKey) {
        encryptionKey = configuredKey.isBlank() ? null : parseKey(configuredKey);
    }

    String generate() {
        byte[] secret = new byte[32];
        random.nextBytes(secret);
        return "sk-" + Base64.getUrlEncoder().withoutPadding().encodeToString(secret);
    }

    EncryptedKey encrypt(String accountId, String key) {
        byte[] nonce = new byte[12];
        random.nextBytes(nonce);
        return new EncryptedKey(crypt(Cipher.ENCRYPT_MODE, accountId, nonce, key.getBytes(US_ASCII)), nonce,
                key.substring(key.length() - 4));
    }

    String reveal(String accountId, byte[] nonce, byte[] ciphertext) {
        return new String(crypt(Cipher.DECRYPT_MODE, accountId, nonce, ciphertext), US_ASCII);
    }

    private byte[] crypt(int mode, String accountId, byte[] nonce, byte[] input) {
        if (encryptionKey == null) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "尚未配置 API Key 加密密钥");
        }
        try {
            var cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(mode, encryptionKey, new GCMParameterSpec(128, nonce));
            cipher.updateAAD(accountId.getBytes(US_ASCII)); // 密文只能在所属账号下解密。
            return cipher.doFinal(input);
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("API Key 加解密失败", ex);
        }
    }

    private static SecretKeySpec parseKey(String configuredKey) {
        byte[] decoded;
        try {
            decoded = Base64.getDecoder().decode(configuredKey);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("API_KEY_ENCRYPTION_KEY 必须是 Base64 编码的 32 字节密钥");
        }
        if (decoded.length != 32) {
            throw new IllegalArgumentException("API_KEY_ENCRYPTION_KEY 必须是 Base64 编码的 32 字节密钥");
        }
        return new SecretKeySpec(decoded, "AES");
    }

    record EncryptedKey(byte[] ciphertext, byte[] nonce, String lastFour) {
    }
}
