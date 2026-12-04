package io.github.yush1x.passkeybackend;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.request;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.charset.StandardCharsets;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import io.github.yush1x.passkeybackend.auth.RegistrationService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialCreationOptions;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.ResultMatcher;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

@SpringBootTest(properties = {
        "spring.datasource.url=jdbc:mysql://127.0.0.1:33306/passkey_test",
        "spring.datasource.username=passkey_test",
        "spring.datasource.password=passkey_test",
        "spring.sql.init.mode=always",
        "api-key.encryption-key=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "passkey.rp-id=" + TestPasskey.RP_ID,
        "passkey.origin=" + TestPasskey.ORIGIN
})
@AutoConfigureMockMvc
class PasskeyFlowsTests {
    private static final String REGISTER_OPTIONS = "/api/register/options";
    private static final String REGISTER_FINISH = "/api/register/finish";
    private static final String LOGIN_OPTIONS = "/webauthn/authenticate/options";
    private static final String LOGIN = "/login/webauthn";
    private static final String PASSKEYS = "/api/passkeys";
    private static final String BIND_STEP_UP = PASSKEYS + "/step-up/bind";
    private static final String BIND_OPTIONS = PASSKEYS + "/options";
    private static final String BIND_VERIFY = PASSKEYS + "/verify";
    private static final String ME = "/api/me";
    private static final String API_KEY = "/api/api-key";
    private static final JsonMapper JSON = new JsonMapper();

    @Autowired
    private MockMvc mvc;
    @Autowired
    private JdbcOperations jdbc;
    private final List<String> usernames = new ArrayList<>();

    @AfterEach
    void removeTestAccounts() {
        // 只清理当前测试创建的账号，保留同一测试库中其他进程的记录。
        for (String username : usernames) {
            jdbc.update("""
                    DELETE FROM api_keys WHERE user_entity_user_id IN (SELECT id FROM user_entities WHERE name = ?)
                    """, username);
            jdbc.update("""
                    DELETE FROM user_credentials
                    WHERE user_entity_user_id IN (SELECT id FROM user_entities WHERE name = ?)
                    """, username);
            jdbc.update("DELETE FROM user_entities WHERE name = ?", username);
        }
    }

    @Nested
    class RegistrationAndLogin {
        // 验证注册成功时账号和首把凭证一起落库，登录时轮换会话 ID 和 CSRF Token，退出时使会话失效。
        @Test
        void registersFirstPasskeyAndUsesItToLogInAndOut() throws Exception {
            String username = newUsername();
            var session = new MockHttpSession();
            var creation = registrationOptions(session, username);
            assertThat(accountCount(username)).isZero();

            var passkey = new TestPasskey(creation);
            finishRegistration(session, passkey.registration(creation)).andExpect(status().isCreated());
            assertThat(accountCount(username)).isOne();
            assertThat(credentialIds(username)).containsExactly(passkey.id());
            mvc.perform(get(ME).session(session)).andExpect(status().isUnauthorized());

            String originalSessionId = session.getId();
            var result = post(session, LOGIN, passkey.assertion(loginOptions(session)))
                    .andExpect(status().isOk()).andReturn();
            assertThat(session.getId()).isNotEqualTo(originalSessionId);
            String originalToken = result.getRequest().getHeader("X-XSRF-TOKEN");
            assertThat(result.getResponse().getCookies()).anySatisfy(cookie -> {
                assertThat(cookie.getName()).isEqualTo("XSRF-TOKEN");
                assertThat(cookie.getValue()).isNotBlank().isNotEqualTo(originalToken);
            });
            assertThat(json(mvc.perform(get(ME).session(session)), status().isOk()).get("username").asString())
                    .isEqualTo(username);

            post(session, "/logout", null).andExpect(status().isNoContent());
            assertThat(session.isInvalid()).isTrue();
            mvc.perform(get(ME)).andExpect(status().isUnauthorized());
        }

        // 验证来源无效的凭证会使注册回滚并消耗 Challenge，重复用户名会被拒绝。
        @Test
        void rejectsInvalidRegistrationAndRollsBackAccountCreation() throws Exception {
            String username = newUsername();
            var session = new MockHttpSession();
            var creation = registrationOptions(session, username);
            var passkey = new TestPasskey(creation);

            finishRegistration(session, passkey.registration(creation, "https://invalid.example"))
                    .andExpect(status().isBadRequest());
            assertThat(accountCount(username)).isZero();
            assertThat(credentialIds(username)).isEmpty();
            finishRegistration(session, passkey.registration(creation)).andExpect(status().isBadRequest());

            var fresh = registrationOptions(session, username);
            var replacement = new TestPasskey(fresh);
            finishRegistration(session, replacement.registration(fresh)).andExpect(status().isCreated());
            assertThat(credentialIds(username)).containsExactly(replacement.id());
            post(session, REGISTER_OPTIONS, Map.of("username", username)).andExpect(status().isConflict());
            assertThat(credentialIds(username)).containsExactly(replacement.id());
        }

        // 验证只有申请 Challenge 的会话可以完成注册，同一注册响应只能成功提交一次。
        @Test
        void registrationChallengeBelongsToItsSessionAndCanOnlyBeUsedOnce() throws Exception {
            String username = newUsername();
            var session = new MockHttpSession();
            var creation = registrationOptions(session, username);
            var passkey = new TestPasskey(creation);
            var response = passkey.registration(creation);

            finishRegistration(new MockHttpSession(), response).andExpect(status().isBadRequest());
            assertThat(accountCount(username)).isZero();
            finishRegistration(session, response).andExpect(status().isCreated());
            finishRegistration(session, response).andExpect(status().isBadRequest());
            assertThat(credentialIds(username)).containsExactly(passkey.id());
        }

        // 验证注册 Challenge 过期后，即使凭证有效也不能创建账号。
        @Test
        void rejectsExpiredRegistrationChallenge() throws Exception {
            String username = newUsername();
            var session = new MockHttpSession();
            var creation = registrationOptions(session, username);
            var passkey = new TestPasskey(creation);

            // 直接设置会话里的到期时间，验证过期行为时无需等待五分钟。
            String attribute = RegistrationService.class.getName() + ".pending";
            var pending = session.getAttribute(attribute);
            var constructor = pending.getClass().getDeclaredConstructor(
                    PublicKeyCredentialCreationOptions.class, Instant.class);
            constructor.setAccessible(true);
            session.setAttribute(attribute,
                    constructor.newInstance(ReflectionTestUtils.getField(pending, "options"), Instant.EPOCH));

            finishRegistration(session, passkey.registration(creation)).andExpect(status().isBadRequest());
            assertThat(accountCount(username)).isZero();
            assertThat(credentialIds(username)).isEmpty();
        }

        // 验证登录断言只能在申请 Challenge 的会话中使用一次，重复提交无法建立新登录态。
        @Test
        void loginChallengeRejectsCrossSessionSubmissionAndReplay() throws Exception {
            var passkey = registerAccount(newUsername());
            var session = new MockHttpSession();
            var otherSession = new MockHttpSession();
            var assertion = passkey.assertion(loginOptions(session));

            loginOptions(otherSession);
            post(otherSession, LOGIN, assertion).andExpect(status().isUnauthorized());
            mvc.perform(get(ME).session(otherSession)).andExpect(status().isUnauthorized());
            post(session, LOGIN, assertion).andExpect(status().isOk());
            post(session, LOGIN, assertion).andExpect(status().isUnauthorized());

            var freshSession = new MockHttpSession();
            loginOptions(freshSession);
            post(freshSession, LOGIN, assertion).andExpect(status().isUnauthorized());
            mvc.perform(get(ME).session(freshSession)).andExpect(status().isUnauthorized());
        }

        // 验证签名校验失败也会消耗 Challenge，重新申请后才可以登录。
        @Test
        void invalidSignatureConsumesLoginChallenge() throws Exception {
            var passkey = registerAccount(newUsername());
            var otherKey = registerAccount(newUsername());
            var session = new MockHttpSession();
            var options = loginOptions(session);

            post(session, LOGIN, passkey.assertion(options, otherKey)).andExpect(status().isUnauthorized());
            post(session, LOGIN, passkey.assertion(options)).andExpect(status().isUnauthorized());
            mvc.perform(get(ME).session(session)).andExpect(status().isUnauthorized());
            login(session, passkey);
            mvc.perform(get(ME).session(session)).andExpect(status().isOk());
        }

        // 验证登录 Challenge 过期后，有效签名也无法建立登录态。
        @Test
        void rejectsExpiredLoginChallenge() throws Exception {
            var passkey = registerAccount(newUsername());
            var session = new MockHttpSession();
            var options = loginOptions(session);
            session.setAttribute("io.github.yush1x.passkeybackend.config.LoginChallengeFilter.expiresAt", Instant.EPOCH);

            post(session, LOGIN, passkey.assertion(options)).andExpect(status().isUnauthorized());
            mvc.perform(get(ME).session(session)).andExpect(status().isUnauthorized());
        }
    }

    @Nested
    class DeviceManagement {
        // 验证第二把凭证可绑定、展示和登录，使用记录按凭证更新，解绑后该凭证无法再登录。
        @Test
        void bindsListsAndRemovesSecondPasskey() throws Exception {
            String username = newUsername();
            var first = registerAccount(username);
            var session = loggedIn(first);
            var second = bindNewPasskey(session, first, "备用设备");

            // MySQL 的时间戳精度为秒，使用固定的旧时间验证登录写回。
            jdbc.update("UPDATE user_credentials SET last_used = ? WHERE credential_id = ?",
                    Timestamp.from(Instant.parse("2020-01-01T00:00:00Z")), second.id());
            var before = list(session);
            var original = findPasskey(before, first);
            assertThat(original.get("label").asString()).isEqualTo("首个 Passkey");
            assertThat(before.size()).isEqualTo(2);
            var added = findPasskey(before, second);
            assertThat(added.get("label").asString()).isEqualTo("备用设备");
            assertThat(added.get("created").isNull()).isFalse();
            assertThat(added.get("signCount").asLong()).isZero();
            assertThat(added.get("lastUsed").isNull()).isFalse();

            var secondSession = loggedIn(second);
            assertThat(json(mvc.perform(get(ME).session(secondSession)), status().isOk()).get("username").asString())
                    .isEqualTo(username);
            var after = list(session);
            assertThat(findPasskey(after, first)).isEqualTo(original);
            var used = findPasskey(after, second);
            assertThat(used.get("signCount").asLong()).isOne();
            assertThat(Instant.parse(used.get("lastUsed").asString()))
                    .isAfter(Instant.parse(added.get("lastUsed").asString()));

            delete(session, second, first).andExpect(status().isNoContent());
            assertThat(list(session)).extracting(item -> item.get("id").asString()).containsExactly(first.id());
            var anonymous = new MockHttpSession();
            post(anonymous, LOGIN, second.assertion(loginOptions(anonymous))).andExpect(status().isUnauthorized());
            mvc.perform(get(ME).session(anonymous)).andExpect(status().isUnauthorized());
            login(anonymous, first);
            assertThat(credentialIds(username)).containsExactly(first.id());
        }

        // 验证匿名请求无法管理凭证，已登录会话缺少 CSRF Token 时也无法解绑。
        @Test
        void requiresLoginAndCsrfForCredentialManagement() throws Exception {
            var anonymous = new MockHttpSession();
            mvc.perform(get(PASSKEYS).session(anonymous)).andExpect(status().isUnauthorized());
            post(anonymous, BIND_OPTIONS, null).andExpect(status().isUnauthorized());
            post(anonymous, BIND_VERIFY, null).andExpect(status().isUnauthorized());

            var first = registerAccount(newUsername());
            delete(anonymous, first).andExpect(status().isUnauthorized());
            var loggedIn = loggedIn(first);
            mvc.perform(request(HttpMethod.DELETE, PASSKEYS + "/" + first.id()).session(loggedIn))
                    .andExpect(status().isForbidden());
            assertThat(list(loggedIn).get(0).get("id").asString()).isEqualTo(first.id());
        }

        // 验证携带有效 CSRF Token 的登录会话也无法通过框架默认路由管理凭证。
        @Test
        void blocksDefaultWebAuthnRegistrationRoutes() throws Exception {
            var first = registerAccount(newUsername());
            var session = loggedIn(first);

            post(session, "/webauthn/register/options", null).andExpect(status().isForbidden());
            post(session, "/webauthn/register", null).andExpect(status().isForbidden());
            mutate(session, HttpMethod.DELETE, "/webauthn/register/" + first.id(), null)
                    .andExpect(status().isForbidden());
            assertThat(list(session).get(0).get("id").asString()).isEqualTo(first.id());
        }

        // 验证凭证列表按账号隔离，其他账号尝试解绑会被拒绝，凭证仍可正常登录。
        @Test
        void onlyListsAndDeletesCredentialsOwnedByCurrentAccount() throws Exception {
            String owner = newUsername();
            var first = registerAccount(owner);
            var ownerSession = loggedIn(first);
            var second = bindNewPasskey(ownerSession, first, "备用设备");
            var other = registerAccount(newUsername());
            var otherSession = loggedIn(other);

            var otherKeys = list(otherSession);
            assertThat(otherKeys.size()).isOne();
            assertThat(otherKeys.get(0).get("id").asString()).isEqualTo(other.id());
            var ownerKeys = list(ownerSession);
            assertThat(ownerKeys).extracting(item -> item.get("id").asString())
                    .containsExactlyInAnyOrder(first.id(), second.id());
            delete(otherSession, second).andExpect(status().isNotFound());
            assertThat(credentialIds(owner)).containsExactlyInAnyOrder(first.id(), second.id());
            loggedIn(second);
        }

        // 验证绑定 Challenge 只能在原会话中使用一次，重复绑定无法覆盖已存凭证的设备名。
        @Test
        void consumesBindingChallengeAndRejectsDuplicateCredential() throws Exception {
            String username = newUsername();
            var first = registerAccount(username);
            var session = loggedIn(first);
            var options = bindingOptions(session, first);
            assertThat(options.at("/excludeCredentials/0/id").asString()).isEqualTo(first.id());
            var second = new TestPasskey(options);
            var response = second.registration(options);

            verifyBinding(loggedIn(first), "备用设备", response).andExpect(status().isBadRequest());
            verifyBinding(session, "备用设备", response).andExpect(status().isCreated());
            verifyBinding(session, "其他名称", response).andExpect(status().isBadRequest());

            var fresh = bindingOptions(session, first);
            verifyBinding(session, "其他名称", second.registration(fresh)).andExpect(status().isConflict());
            assertThat(credentialIds(username)).containsExactlyInAnyOrder(first.id(), second.id());
            assertThat(findPasskey(list(session), second).get("label").asString()).isEqualTo("备用设备");
        }

        @Test
        void requiresAnExistingPasskeyAndConsumesBindingProofOnce() throws Exception {
            var existing = registerAccount(newUsername());
            var other = registerAccount(newUsername());
            var session = loggedIn(existing);
            post(session, BIND_OPTIONS, null).andExpect(status().isBadRequest());

            var options = json(post(session, BIND_STEP_UP, null), status().isOk());
            post(session, BIND_OPTIONS, proof(options, other)).andExpect(status().isForbidden());
            post(session, BIND_OPTIONS, proof(options, existing)).andExpect(status().isForbidden());

            var anotherSession = loggedIn(existing);
            var fresh = proof(json(post(session, BIND_STEP_UP, null), status().isOk()), existing);
            post(anotherSession, BIND_OPTIONS, fresh).andExpect(status().isForbidden());
            post(session, BIND_OPTIONS, fresh).andExpect(status().isOk());
            post(session, BIND_OPTIONS, fresh).andExpect(status().isForbidden());
            assertThat(list(session).size()).isOne();
        }

        @Test
        void requiresAnotherPasskeyBeforeDeletingAnOwnedCredential() throws Exception {
            var first = registerAccount(newUsername());
            var session = loggedIn(first);
            var second = bindNewPasskey(session, first, "备用设备");
            delete(session, second).andExpect(status().isForbidden());

            var options = json(post(session, deletePath(second) + "/step-up", null), status().isOk());
            assertThat(options.at("/publicKey/allowCredentials/0/id").asString()).isEqualTo(first.id());
            mutate(session, HttpMethod.DELETE, deletePath(second), proof(options, second))
                    .andExpect(status().isForbidden());
            assertThat(list(session).size()).isEqualTo(2);
        }

        // 验证只剩一把凭证时拒绝解绑，以保留账号的登录方式。
        @Test
        void cannotRemoveLastPasskey() throws Exception {
            String username = newUsername();
            var first = registerAccount(username);
            delete(loggedIn(first), first).andExpect(status().isConflict());
            assertThat(credentialIds(username)).containsExactly(first.id());
        }

        // 验证两个会话同时解绑不同凭证时只有一个请求成功，剩余凭证仍可登录。
        @Test
        void concurrentRemovalsFromDifferentSessionsLeaveOnePasskey() throws Exception {
            String username = newUsername();
            var first = registerAccount(username);
            var firstSession = loggedIn(first);
            var second = bindNewPasskey(firstSession, first, "备用设备");
            var secondSession = loggedIn(second);
            var firstRemoval = deletionProof(firstSession, first, second);
            var secondRemoval = deletionProof(secondSession, second, first);
            var ready = new CountDownLatch(2);
            var start = new CountDownLatch(1);

            // 两个独立会话一起发起解绑，让 MySQL 的事务处理同一账号的竞争。
            try (var executor = Executors.newFixedThreadPool(2)) {
                var removeFirst = executor.submit(() -> concurrentDelete(firstSession, first, firstRemoval, ready, start));
                var removeSecond = executor.submit(() -> concurrentDelete(secondSession, second, secondRemoval, ready, start));
                assertThat(ready.await(5, TimeUnit.SECONDS)).isTrue();
                start.countDown();
                int firstStatus = removeFirst.get(15, TimeUnit.SECONDS);
                int secondStatus = removeSecond.get(15, TimeUnit.SECONDS);
                assertThat(List.of(firstStatus, secondStatus)).containsExactlyInAnyOrder(204, 409);
                var remaining = firstStatus == 409 ? first : second;
                assertThat(credentialIds(username)).containsExactly(remaining.id());
                loggedIn(remaining);
            }
        }
    }

    @Nested
    class ApiKeyManagement {
        @Test
        void revealsAndResetsOnlyWithFreshProofAndStoresCiphertext() throws Exception {
            String username = newUsername();
            var first = registerAccount(username);
            var session = loggedIn(first);
            var empty = json(mvc.perform(get(API_KEY).session(session)), status().isOk());
            assertThat(empty.get("maskedKey").isNull()).isTrue();
            assertThat(empty.get("updatedAt").isNull()).isTrue();
            post(session, API_KEY + "/step-up/options", Map.of("action", "reveal")).andExpect(status().isNotFound());
            assertThat(empty).isEqualTo(json(mvc.perform(get(API_KEY).session(session)), status().isOk()));

            var created = json(post(session, API_KEY, apiKeyProof(session, first, "create"))
                    .andExpect(header().string("Cache-Control", "no-store")),
                    status().isCreated());
            var summary = json(mvc.perform(get(API_KEY).session(session)), status().isOk());
            assertThat(summary.has("key")).isFalse();
            assertThat(summary.get("maskedKey").asString()).matches("sk-\\*{4}[A-Za-z0-9_-]{4}");
            assertThat(created.get("maskedKey")).isEqualTo(summary.get("maskedKey"));
            post(session, API_KEY, apiKeyProof(session, first, "create")).andExpect(status().isConflict());

            var reveal = apiKeyProof(session, first, "reveal");
            var plaintext = json(post(session, API_KEY + "/reveal", reveal)
                    .andExpect(header().string("Cache-Control", "no-store")), status().isOk()).get("key").asString();
            assertThat(plaintext).matches("sk-[A-Za-z0-9_-]{43}").endsWith(summary.get("maskedKey").asString().substring(7));
            assertThat(plaintext).isEqualTo(created.get("key").asString());
            var ciphertext = jdbc.queryForObject("""
                    SELECT HEX(ciphertext) FROM api_keys WHERE user_entity_user_id =
                    (SELECT id FROM user_entities WHERE name = ?)
                    """, String.class, username);
            assertThat(ciphertext).doesNotContain(HexFormat.of().withUpperCase()
                    .formatHex(plaintext.getBytes(StandardCharsets.US_ASCII)));
            post(session, API_KEY + "/reveal", reveal).andExpect(status().isForbidden());

            var secondSession = loggedIn(first);
            var staleReveal = apiKeyProof(secondSession, first, "reveal");
            var reset = apiKeyProof(session, first, "reset");
            var resetSummary = json(post(session, API_KEY + "/reset", reset), status().isOk());
            assertThat(resetSummary.has("key")).isFalse();
            post(session, API_KEY + "/reset", reset).andExpect(status().isForbidden());
            post(secondSession, API_KEY + "/reveal", staleReveal).andExpect(status().isForbidden());
            var next = json(post(session, API_KEY + "/reveal", apiKeyProof(session, first, "reveal")), status().isOk());
            assertThat(next.get("key").asString()).isNotEqualTo(plaintext)
                    .endsWith(resetSummary.get("maskedKey").asString().substring(7));
        }

        @Test
        void rejectsOrdinaryLoginAndProofsFromADifferentOperationSessionOrAccount() throws Exception {
            var first = registerAccount(newUsername());
            var other = registerAccount(newUsername());
            var session = loggedIn(first);
            var anotherSession = loggedIn(first);
            var otherSession = loggedIn(other);
            mvc.perform(get(API_KEY).session(new MockHttpSession())).andExpect(status().isUnauthorized());
            post(new MockHttpSession(), API_KEY, null).andExpect(status().isUnauthorized());
            mvc.perform(request(HttpMethod.POST, API_KEY).session(session)).andExpect(status().isForbidden());
            post(session, API_KEY, apiKeyProof(session, first, "create")).andExpect(status().isCreated());
            assertThat(json(mvc.perform(get(API_KEY).session(otherSession)), status().isOk()).get("maskedKey").isNull())
                    .isTrue();
            post(otherSession, API_KEY, apiKeyProof(otherSession, other, "create")).andExpect(status().isCreated());
            post(session, API_KEY + "/reveal", null).andExpect(status().isBadRequest());
            post(session, API_KEY + "/reset", Map.of("challengeId", UUID.randomUUID(),
                    "assertion", first.assertion(loginOptions(session)))).andExpect(status().isForbidden());

            var reveal = apiKeyProof(session, first, "reveal");
            post(anotherSession, API_KEY + "/reveal", reveal).andExpect(status().isForbidden());
            post(otherSession, API_KEY + "/reveal", reveal).andExpect(status().isForbidden());
            post(session, API_KEY + "/reset", reveal).andExpect(status().isForbidden());
            post(session, API_KEY + "/reveal", reveal).andExpect(status().isForbidden());

            var wrongCredential = apiKeyProof(session, other, "reset");
            post(session, API_KEY + "/reset", wrongCredential).andExpect(status().isForbidden());
        }

        @Test
        void creationRequiresFreshProofFromTheCurrentAccountAndSession() throws Exception {
            var first = registerAccount(newUsername());
            var other = registerAccount(newUsername());
            var session = loggedIn(first);
            var anotherSession = loggedIn(first);
            post(session, API_KEY, null).andExpect(status().isBadRequest());
            post(session, API_KEY, Map.of("challengeId", UUID.randomUUID(),
                    "assertion", first.assertion(loginOptions(session)))).andExpect(status().isForbidden());
            post(session, API_KEY, apiKeyProof(session, other, "create")).andExpect(status().isForbidden());

            var create = apiKeyProof(session, first, "create");
            post(anotherSession, API_KEY, create).andExpect(status().isForbidden());
            assertThat(json(mvc.perform(get(API_KEY).session(session)), status().isOk()).get("maskedKey").isNull())
                    .isTrue(); // 未获授权的请求不能留下密钥。
            post(session, API_KEY, create).andExpect(status().isCreated());
            post(session, API_KEY, create).andExpect(status().isForbidden());
            post(session, API_KEY, apiKeyProof(session, first, "reveal")).andExpect(status().isForbidden());
        }

        @Test
        void concurrentCreationReturnsPlaintextToOnlyOneRequest() throws Exception {
            var passkey = registerAccount(newUsername());
            var firstSession = loggedIn(passkey);
            var secondSession = loggedIn(passkey);
            var firstProof = apiKeyProof(firstSession, passkey, "create");
            var secondProof = apiKeyProof(secondSession, passkey, "create");
            var ready = new CountDownLatch(2);
            var start = new CountDownLatch(1);

            try (var executor = Executors.newFixedThreadPool(2)) {
                var first = executor.submit(() -> concurrentCreation(firstSession, firstProof, ready, start));
                var second = executor.submit(() -> concurrentCreation(secondSession, secondProof, ready, start));
                assertThat(ready.await(5, TimeUnit.SECONDS)).isTrue();
                start.countDown();
                var responses = List.of(first.get(15, TimeUnit.SECONDS), second.get(15, TimeUnit.SECONDS));
                assertThat(responses).extracting(MockHttpServletResponse::getStatus).containsExactlyInAnyOrder(201, 409);
                assertThat(responses.stream().filter(response -> response.getStatus() == 201).findFirst().orElseThrow()
                        .getContentAsString()).contains("\"key\"");
                assertThat(responses.stream().filter(response -> response.getStatus() == 409).findFirst().orElseThrow()
                        .getContentAsString()).doesNotContain("\"key\"");
            }
        }

        private MockHttpServletResponse concurrentCreation(MockHttpSession session,
                Map<String, Object> proof, CountDownLatch ready, CountDownLatch start) throws Exception {
            ready.countDown();
            assertThat(start.await(5, TimeUnit.SECONDS)).isTrue();
            return post(session, API_KEY, proof).andReturn().getResponse();
        }
    }

    private String newUsername() {
        String name = "test-" + UUID.randomUUID();
        usernames.add(name);
        return name;
    }

    private int accountCount(String username) {
        return jdbc.queryForObject("SELECT COUNT(*) FROM user_entities WHERE name = ?", Integer.class, username);
    }

    private List<String> credentialIds(String username) {
        return jdbc.queryForList("""
                SELECT c.credential_id FROM user_credentials c
                JOIN user_entities u ON c.user_entity_user_id = u.id
                WHERE u.name = ?
                """, String.class, username);
    }

    private TestPasskey registerAccount(String username) throws Exception {
        var session = new MockHttpSession();
        var options = registrationOptions(session, username);
        var passkey = new TestPasskey(options);
        finishRegistration(session, passkey.registration(options)).andExpect(status().isCreated());
        return passkey;
    }

    private JsonNode registrationOptions(MockHttpSession session, String username) throws Exception {
        return json(post(session, REGISTER_OPTIONS, Map.of("username", username)), status().isOk());
    }

    private ResultActions finishRegistration(MockHttpSession session, Map<String, Object> credential) throws Exception {
        return post(session, REGISTER_FINISH, Map.of("credential", credential));
    }

    private JsonNode loginOptions(MockHttpSession session) throws Exception {
        return json(post(session, LOGIN_OPTIONS, null), status().isOk());
    }

    private void login(MockHttpSession session, TestPasskey passkey) throws Exception {
        post(session, LOGIN, passkey.assertion(loginOptions(session))).andExpect(status().isOk());
    }

    private MockHttpSession loggedIn(TestPasskey passkey) throws Exception {
        var session = new MockHttpSession();
        login(session, passkey);
        return session;
    }

    private JsonNode bindingOptions(MockHttpSession session, TestPasskey existing) throws Exception {
        var options = json(post(session, BIND_STEP_UP, null), status().isOk());
        return json(post(session, BIND_OPTIONS, proof(options, existing)), status().isOk());
    }

    private TestPasskey bindNewPasskey(MockHttpSession session, TestPasskey existing, String label) throws Exception {
        var options = bindingOptions(session, existing);
        var passkey = new TestPasskey(options);
        var saved = json(verifyBinding(session, label, passkey.registration(options)), status().isCreated());
        assertThat(saved.get("id").asString()).isEqualTo(passkey.id());
        return passkey;
    }

    private ResultActions verifyBinding(MockHttpSession session, String label, Map<String, Object> credential)
            throws Exception {
        return post(session, BIND_VERIFY, Map.of("label", label, "credential", credential));
    }

    private JsonNode list(MockHttpSession session) throws Exception {
        return json(mvc.perform(get(PASSKEYS).session(session)), status().isOk());
    }

    private JsonNode findPasskey(JsonNode listed, TestPasskey passkey) {
        for (JsonNode item : listed) {
            if (item.get("id").asString().equals(passkey.id())) {
                return item;
            }
        }
        throw new AssertionError("列表缺少凭证 " + passkey.id());
    }

    private int concurrentDelete(MockHttpSession session, TestPasskey passkey, Map<String, Object> proof, CountDownLatch ready,
            CountDownLatch start) throws Exception {
        ready.countDown();
        assertThat(start.await(5, TimeUnit.SECONDS)).isTrue();
        return mutate(session, HttpMethod.DELETE, deletePath(passkey), proof).andReturn().getResponse().getStatus();
    }

    private ResultActions delete(MockHttpSession session, TestPasskey passkey) throws Exception {
        return mutate(session, HttpMethod.DELETE, deletePath(passkey), null);
    }

    private ResultActions delete(MockHttpSession session, TestPasskey target, TestPasskey remaining) throws Exception {
        return mutate(session, HttpMethod.DELETE, deletePath(target), deletionProof(session, target, remaining));
    }

    private Map<String, Object> deletionProof(MockHttpSession session, TestPasskey target, TestPasskey remaining) throws Exception {
        return proof(json(post(session, deletePath(target) + "/step-up", null), status().isOk()), remaining);
    }

    private String deletePath(TestPasskey passkey) {
        return PASSKEYS + "/" + passkey.id();
    }

    private Map<String, Object> apiKeyProof(MockHttpSession session, TestPasskey passkey, String action) throws Exception {
        var options = json(post(session, API_KEY + "/step-up/options", Map.of("action", action)), status().isOk());
        return proof(options, passkey);
    }

    private Map<String, Object> proof(JsonNode options, TestPasskey passkey) throws Exception {
        return Map.of("challengeId", options.get("challengeId").asString(), "assertion", passkey.assertion(options.get("publicKey")));
    }

    private ResultActions post(MockHttpSession session, String path, Object body) throws Exception {
        return mutate(session, HttpMethod.POST, path, body);
    }

    private ResultActions mutate(MockHttpSession session, HttpMethod method, String path, Object body) throws Exception {
        // 使用真实的 Cookie 和请求头，覆盖 SPA 的 CSRF 约定。
        var token = mvc.perform(get(ME).session(session)).andReturn().getResponse().getCookie("XSRF-TOKEN");
        assertThat(token).isNotNull();
        var request = request(method, path).session(session).cookie(token).header("X-XSRF-TOKEN", token.getValue())
                .with(mockRequest -> {
                    // 模拟浏览器带回的会话 ID，使 MockMvc 验证登录后轮换会话 ID 的行为。
                    mockRequest.setRequestedSessionId(session.getId());
                    mockRequest.setRequestedSessionIdFromCookie(true);
                    return mockRequest;
                });
        if (body != null) {
            request.contentType(MediaType.APPLICATION_JSON).content(JSON.writeValueAsBytes(body));
        }
        return mvc.perform(request);
    }

    private JsonNode json(ResultActions result, ResultMatcher status) throws Exception {
        return JSON.readTree(result.andExpect(status).andReturn().getResponse().getContentAsByteArray());
    }
}
