package io.github.yush1x.passkeybackend.apikey;

import java.security.Principal;

import io.github.yush1x.passkeybackend.auth.PasskeyStepUp;
import io.github.yush1x.passkeybackend.auth.PasskeyStepUp.Action;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api/api-key")
class ApiKeyController {
    private final ApiKeyService keys;

    ApiKeyController(ApiKeyService keys) {
        this.keys = keys;
    }

    @GetMapping
    ApiKeyService.Summary summary(Principal principal) {
        return keys.summary(principal.getName());
    }

    @PostMapping
    ResponseEntity<ApiKeyService.Created> create(Principal principal, @Valid @RequestBody PasskeyStepUp.Proof proof,
            HttpServletRequest request) {
        return ResponseEntity.status(HttpStatus.CREATED).cacheControl(CacheControl.noStore())
                .body(keys.create(principal.getName(), proof, request.getSession(false)));
    }

    @PostMapping("/step-up/options")
    PasskeyStepUp.Options options(Principal principal, @Valid @RequestBody StepUpRequest body,
            HttpServletRequest request) {
        var action = switch (body.action()) {
            case "create" -> Action.CREATE_API_KEY;
            case "reveal" -> Action.REVEAL_API_KEY;
            case "reset" -> Action.RESET_API_KEY;
            default -> throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "未知的 API Key 操作");
        };
        return keys.options(principal.getName(), action, request.getSession());
    }

    @PostMapping("/reveal")
    ResponseEntity<Plaintext> reveal(Principal principal, @Valid @RequestBody PasskeyStepUp.Proof proof,
            HttpServletRequest request) {
        var key = keys.reveal(principal.getName(), proof, request.getSession(false));
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(new Plaintext(key));
    }

    @PostMapping("/reset")
    ApiKeyService.Summary reset(Principal principal, @Valid @RequestBody PasskeyStepUp.Proof proof,
            HttpServletRequest request) {
        return keys.reset(principal.getName(), proof, request.getSession(false));
    }

    record StepUpRequest(@NotBlank String action) {
    }

    record Plaintext(String key) {
    }
}
