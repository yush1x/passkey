package io.github.yush1x.passkeybackend.passkey;

import java.security.Principal;
import java.util.List;

import io.github.yush1x.passkeybackend.auth.PasskeyStepUp;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpStatus;
import org.springframework.security.web.webauthn.api.AuthenticatorAttestationResponse;
import org.springframework.security.web.webauthn.api.PublicKeyCredential;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialCreationOptions;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/passkeys")
public class PasskeyController {
    private final PasskeyService passkeys;

    public PasskeyController(PasskeyService passkeys) {
        this.passkeys = passkeys;
    }

    @GetMapping
    List<PasskeyService.Passkey> list(Principal principal) {
        return passkeys.list(principal.getName());
    }

    @PostMapping("/step-up/bind")
    PasskeyStepUp.Options bindingStepUp(Principal principal, HttpServletRequest request) {
        return passkeys.bindingStepUp(principal.getName(), request.getSession());
    }

    @PostMapping("/options")
    PublicKeyCredentialCreationOptions options(Principal principal, @Valid @RequestBody PasskeyStepUp.Proof proof,
            HttpServletRequest request) {
        return passkeys.options(principal.getName(), proof, request.getSession());
    }

    @PostMapping("/verify")
    @ResponseStatus(HttpStatus.CREATED)
    PasskeyService.Passkey verify(Principal principal, @Valid @RequestBody Verification body,
            HttpServletRequest request) {
        return passkeys.verify(principal.getName(), body.label().strip(), body.credential(), request.getSession(false));
    }

    @PostMapping("/{id}/step-up")
    PasskeyStepUp.Options deletionStepUp(Principal principal, @PathVariable String id, HttpServletRequest request) {
        return passkeys.deletionStepUp(principal.getName(), id, request.getSession());
    }

    @DeleteMapping("/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void delete(Principal principal, @PathVariable String id,
            @Valid @RequestBody(required = false) PasskeyStepUp.Proof proof, HttpServletRequest request) {
        passkeys.delete(principal.getName(), id, proof, request.getSession(false));
    }

    record Verification(@NotBlank @Size(max = 100) String label,
            @NotNull PublicKeyCredential<AuthenticatorAttestationResponse> credential) {
    }
}
