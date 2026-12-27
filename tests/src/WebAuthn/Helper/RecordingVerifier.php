<?php

declare(strict_types=1);

namespace WaffleTests\Commons\Auth\WebAuthn\Helper;

use Waffle\Commons\Auth\WebAuthn\Exception\InvalidWebAuthnAssertionException;
use Waffle\Commons\Contracts\Auth\WebAuthn\AssertionOptionsInterface;
use Waffle\Commons\Contracts\Auth\WebAuthn\RegisteredCredentialInterface;
use Waffle\Commons\Contracts\Auth\WebAuthn\RegistrationOptionsInterface;
use Waffle\Commons\Contracts\Auth\WebAuthn\WebAuthnUserInterface;
use Waffle\Commons\Contracts\Auth\WebAuthn\WebAuthnVerifierInterface;

/**
 * Verifier double that records the descriptors the ceremony asks login options for, and why each assertion was
 * refused; it decides nothing itself.
 */
final class RecordingVerifier implements WebAuthnVerifierInterface
{
    /** @var list<RegisteredCredentialInterface> */
    public private(set) array $allowed = [];

    /** @var list<string> The library's reason for each refused assertion. */
    public private(set) array $refusals = [];

    public function __construct(
        private readonly WebAuthnVerifierInterface $inner = new StubVerifier(),
    ) {}

    #[\Override]
    public function createRegistrationOptions(
        WebAuthnUserInterface $user,
        array $existing = [],
    ): RegistrationOptionsInterface {
        return $this->inner->createRegistrationOptions($user, $existing);
    }

    #[\Override]
    public function verifyRegistration(
        RegistrationOptionsInterface $options,
        string $clientResponseJson,
    ): RegisteredCredentialInterface {
        return $this->inner->verifyRegistration($options, $clientResponseJson);
    }

    #[\Override]
    public function createAssertionOptions(array $allowed = []): AssertionOptionsInterface
    {
        $this->allowed = $allowed;

        return $this->inner->createAssertionOptions($allowed);
    }

    #[\Override]
    public function verifyAssertion(
        AssertionOptionsInterface $options,
        string $clientResponseJson,
        RegisteredCredentialInterface $credential,
    ): int {
        try {
            return $this->inner->verifyAssertion($options, $clientResponseJson, $credential);
        } catch (InvalidWebAuthnAssertionException $refused) {
            $this->refusals[] = $refused->getPrevious()?->getMessage() ?? $refused->getMessage();

            throw $refused;
        }
    }
}
