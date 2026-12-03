package io.github.yush1x.passkeybackend.auth;

import java.security.Principal;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpStatus;
import org.springframework.security.web.webauthn.api.AuthenticatorAttestationResponse;
import org.springframework.security.web.webauthn.api.PublicKeyCredential;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialCreationOptions;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api")
public class AuthController {
    private final RegistrationService registration;

    public AuthController(RegistrationService registration) {
        this.registration = registration;
    }

    @PostMapping("/register/options")
    PublicKeyCredentialCreationOptions registrationOptions(@Valid @RequestBody RegistrationOptions request,
            HttpServletRequest httpRequest) {
        return registration.start(request.username(), httpRequest.getSession());
    }

    @PostMapping("/register/finish")
    @ResponseStatus(HttpStatus.CREATED)
    void finishRegistration(@Valid @RequestBody RegistrationFinish request, HttpServletRequest httpRequest) {
        registration.finish(request.credential(), httpRequest.getSession(false));
    }

    @GetMapping("/me")
    CurrentUser me(Principal principal) {
        return new CurrentUser(principal.getName());
    }

    record RegistrationOptions(@NotBlank @Size(max = 100) String username) {
    }

    record RegistrationFinish(@NotNull PublicKeyCredential<AuthenticatorAttestationResponse> credential) {
    }

    record CurrentUser(String username) {
    }
}
