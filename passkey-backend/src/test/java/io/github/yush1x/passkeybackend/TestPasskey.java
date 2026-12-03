package io.github.yush1x.passkeybackend;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import com.webauthn4j.converter.AttestationObjectConverter;
import com.webauthn4j.converter.AuthenticatorDataConverter;
import com.webauthn4j.converter.util.ObjectConverter;
import com.webauthn4j.data.attestation.AttestationObject;
import com.webauthn4j.data.attestation.authenticator.AAGUID;
import com.webauthn4j.data.attestation.authenticator.AttestedCredentialData;
import com.webauthn4j.data.attestation.authenticator.AuthenticatorData;
import com.webauthn4j.data.attestation.authenticator.EC2COSEKey;
import com.webauthn4j.data.attestation.statement.COSEAlgorithmIdentifier;
import com.webauthn4j.data.attestation.statement.NoneAttestationStatement;
import com.webauthn4j.data.extension.authenticator.RegistrationExtensionAuthenticatorOutput;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

final class TestPasskey {
    static final String RP_ID = "localhost";
    static final String ORIGIN = "http://localhost:5173";

    private static final JsonMapper JSON = new JsonMapper();
    private static final ObjectConverter CONVERTER = new ObjectConverter();
    private static final byte VERIFIED = AuthenticatorData.BIT_UP | AuthenticatorData.BIT_UV;
    private final byte[] id = new byte[32];
    private final KeyPair keys;
    private final String userHandle;
    private long signCount;

    TestPasskey(JsonNode creationOptions) throws Exception {
        new SecureRandom().nextBytes(id);
        var generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        keys = generator.generateKeyPair();
        userHandle = creationOptions.at("/user/id").asString();
    }

    String id() {
        return base64(id);
    }

    Map<String, Object> registration(JsonNode options) throws Exception {
        return registration(options, ORIGIN);
    }

    Map<String, Object> registration(JsonNode options, String origin) throws Exception {
        // 生成测试专用的公开凭证数据，使请求走完整的注册验证和持久化流程。
        var publicKey = EC2COSEKey.create((ECPublicKey) keys.getPublic(), COSEAlgorithmIdentifier.ES256);
        var credential = new AttestedCredentialData(AAGUID.ZERO, id, publicKey);
        var data = new AuthenticatorData<RegistrationExtensionAuthenticatorOutput>(hash(RP_ID),
                (byte) (VERIFIED | AuthenticatorData.BIT_AT), 0, credential);
        var attestation = new AttestationObject(data, new NoneAttestationStatement());
        return publicKeyCredential(Map.of(
                "clientDataJSON", base64(clientData("webauthn.create", options, origin)),
                "attestationObject", new AttestationObjectConverter(CONVERTER).convertToBase64urlString(attestation),
                "transports", List.of("internal")));
    }

    Map<String, Object> assertion(JsonNode options) throws Exception {
        return assertion(options, keys);
    }

    Map<String, Object> assertion(JsonNode options, TestPasskey otherKey) throws Exception {
        return assertion(options, otherKey.keys);
    }

    private Map<String, Object> assertion(JsonNode options, KeyPair signingKeys) throws Exception {
        // 每把凭证独立递增计数，便于验证登录后只更新所用设备的记录。
        var authenticatorData = new AuthenticatorData<>(hash(RP_ID), VERIFIED, ++signCount);
        byte[] data = new AuthenticatorDataConverter(CONVERTER).convert(authenticatorData);
        byte[] clientData = clientData("webauthn.get", options, ORIGIN);
        var signature = Signature.getInstance("SHA256withECDSA");
        signature.initSign(signingKeys.getPrivate());
        signature.update(data);
        signature.update(MessageDigest.getInstance("SHA-256").digest(clientData));
        return publicKeyCredential(Map.of(
                "clientDataJSON", base64(clientData), "authenticatorData", base64(data),
                "signature", base64(signature.sign()), "userHandle", userHandle));
    }

    private Map<String, Object> publicKeyCredential(Map<String, Object> response) {
        return Map.of("id", id(), "rawId", id(), "type", "public-key", "response", response,
                "clientExtensionResults", Map.of());
    }

    private static byte[] clientData(String type, JsonNode options, String origin) {
        return JSON.writeValueAsBytes(Map.of("type", type, "challenge", options.get("challenge").asString(),
                "origin", origin, "crossOrigin", false));
    }

    private static byte[] hash(String value) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
    }

    private static String base64(byte[] value) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(value);
    }
}
