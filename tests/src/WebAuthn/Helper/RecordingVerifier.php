<?php

declare(strict_types=1);

namespace WaffleTests\Commons\Auth\WebAuthn\Helper;

use Waffle\Commons\Auth\WebAuthn\AssertionOptions;
use Waffle\Commons\Contracts\Auth\WebAuthn\AssertionOptionsInterface;
use Waffle\Commons\Contracts\Auth\WebAuthn\RegisteredCredentialInterface;
use Waffle\Commons\Contracts\Auth\WebAuthn\RegistrationOptionsInterface;
use Waffle\Commons\Contracts\Auth\WebAuthn\WebAuthnUserInterface;
use Waffle\Commons\Contracts\Auth\WebAuthn\WebAuthnVerifierInterface;

/** Verifier double that records the descriptors the ceremony asks login options for. */
final class RecordingVerifier implements WebAuthnVerifierInterface
{
    /** @var list<RegisteredCredentialInterface> */
    public private(set) array $allowed = [];

    private readonly StubVerifier $inner;

    public function __construct()
    {
        $this->inner = new StubVerifier();
    }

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

        return new AssertionOptions('assert-challenge', '{"challenge":"assert-challenge"}');
    }

    #[\Override]
    public function verifyAssertion(
        AssertionOptionsInterface $options,
        string $clientResponseJson,
        RegisteredCredentialInterface $credential,
    ): int {
        return $this->inner->verifyAssertion($options, $clientResponseJson, $credential);
    }
}
