<?php

declare(strict_types=1);

namespace Waffle\Commons\Auth\WebAuthn;

use Waffle\Commons\Auth\Exception\MissingAuthSecretException;
use Waffle\Commons\Auth\WebAuthn\Exception\InvalidWebAuthnRegistrationException;
use Waffle\Commons\Auth\WebAuthn\Exception\WebAuthnException;
use Waffle\Commons\Contracts\Auth\Constant;
use Waffle\Commons\Contracts\Auth\WebAuthn\AssertionOptionsInterface;
use Waffle\Commons\Contracts\Auth\WebAuthn\CredentialRepositoryInterface;
use Waffle\Commons\Contracts\Auth\WebAuthn\Exception\InvalidWebAuthnRegistrationExceptionInterface;
use Waffle\Commons\Contracts\Auth\WebAuthn\Exception\WebAuthnExceptionInterface;
use Waffle\Commons\Contracts\Auth\WebAuthn\RegisteredCredentialInterface;
use Waffle\Commons\Contracts\Auth\WebAuthn\RegistrationOptionsInterface;
use Waffle\Commons\Contracts\Auth\WebAuthn\WebAuthnRegistrationStoreInterface;
use Waffle\Commons\Contracts\Auth\WebAuthn\WebAuthnUserInterface;
use Waffle\Commons\Contracts\Auth\WebAuthn\WebAuthnVerifierInterface;
use Waffle\Commons\Utils\Codec\Base64Url;
use Waffle\Commons\Utils\Security\KeyMaterial;

/**
 * Registration (enrolment) ceremony service for WebAuthn passkeys (AUTH-01).
 *
 * Bookends the attestation ceremony, separate from the inbound
 * {@see WebAuthnAuthenticator}: it issues the creation options to send the
 * browser and, on a verified attestation response, persists the new credential
 * through the app's {@see CredentialRepositoryInterface}. It also issues login
 * options scoped to a user's enrolled passkeys.
 *
 * Stateless: the challenge that {@see self::startRegistration()} mints travels in
 * the returned options for the app to persist server-side against the pending
 * ceremony — never in worker memory, never round-tripped through the client —
 * and is replayed by ceremony id to {@see self::completeRegistration()} through
 * the injected {@see WebAuthnRegistrationStoreInterface} (single use, bounded
 * TTL). Credential storage is the injected repository, never this service.
 */
final readonly class WebAuthnCeremony
{
    /** Bytes of the HMAC the decoy credential id is cut from (a typical platform id length). */
    private const int DECOY_ID_BYTES = 32;

    /** Transports a decoy descriptor advertises (those of a platform passkey). */
    private const array DECOY_TRANSPORTS = ['internal', 'hybrid'];

    /**
     * @param WebAuthnRegistrationStoreInterface|null $registrations Server-held,
     *        single-use registration options, required by
     *        {@see self::completeRegistration()}.
     * @param string|null $decoySecret At least `Constant::MIN_SECRET_BYTES` bytes of
     *        key material under {@see KeyMaterial} (hex and base64 decoded first):
     *        when set, {@see self::startAuthentication()} answers an unknown user
     *        handle with a deterministic decoy descriptor instead of an empty list.
     *
     * @throws MissingAuthSecretException A decoy secret shorter than
     *         `Constant::MIN_SECRET_BYTES` (fail-closed boot).
     */
    public function __construct(
        private WebAuthnVerifierInterface $verifier,
        private CredentialRepositoryInterface $credentials,
        private ?WebAuthnRegistrationStoreInterface $registrations = null,
        #[\SensitiveParameter]
        private ?string $decoySecret = null,
    ) {
        if ($this->decoySecret !== null && !KeyMaterial::isStrong($this->decoySecret, Constant::MIN_SECRET_BYTES)) {
            throw new MissingAuthSecretException(sprintf(
                'The WebAuthn decoy secret is weaker than %s; refusing to initialize the ceremony.',
                KeyMaterial::rule(Constant::MIN_SECRET_BYTES),
            ));
        }
    }

    /**
     * Build registration options for enrolling a new passkey, excluding the
     * user's already-enrolled credentials to prevent double-registration.
     *
     * @throws WebAuthnExceptionInterface The options cannot be built (fail-closed).
     */
    public function startRegistration(WebAuthnUserInterface $user): RegistrationOptionsInterface
    {
        return $this->verifier->createRegistrationOptions($user, $this->credentials->findByUserHandle($user->id()));
    }

    /**
     * Replay the options the server issued for the enrolment ceremony `$ceremonyId`
     * (taken, single use, from the injected {@see WebAuthnRegistrationStoreInterface}),
     * then verify the attestation response against them, persist the credential
     * and return what was stored. The client never supplies the options it is
     * verified against, so it cannot pick the user handle or drop user verification.
     *
     * A credential id that is already registered (to anyone) is refused
     * (WebAuthn L3 §7.1 step 22): with `none` attestation a client chooses its
     * credential id, and saving it would replace another user's passkey.
     *
     * @throws InvalidWebAuthnRegistrationException Unknown, consumed or expired ceremony.
     * @throws InvalidWebAuthnRegistrationExceptionInterface A failed attestation, or
     *         an already-registered credential id.
     * @throws WebAuthnException No registration store is configured (a wiring fault).
     */
    public function completeRegistration(string $ceremonyId, string $clientResponseJson): RegisteredCredentialInterface
    {
        if ($this->registrations === null) {
            throw new WebAuthnException('No WebAuthn registration store is configured; cannot complete the ceremony.');
        }

        $options = $ceremonyId === '' ? null : $this->registrations->take($ceremonyId);
        if ($options === null) {
            throw new InvalidWebAuthnRegistrationException('Unknown or expired WebAuthn registration ceremony.');
        }

        return $this->enrol($options, $clientResponseJson);
    }

    /**
     * Verify and persist as {@see self::completeRegistration()} does, against the
     * options the caller passes: they MUST be the exact options the server issued
     * and kept server-side, never options returned by the client, and nothing here
     * can check it.
     *
     * @throws InvalidWebAuthnRegistrationExceptionInterface When attestation
     *         verification fails or the credential id is already registered (the
     *         credential is never persisted).
     */
    #[\Deprecated(message: 'use completeRegistration()', since: '0.1.0-beta8')]
    public function finishRegistration(
        RegistrationOptionsInterface $options,
        string $clientResponseJson,
    ): RegisteredCredentialInterface {
        return $this->enrol($options, $clientResponseJson);
    }

    /**
     * @throws InvalidWebAuthnRegistrationExceptionInterface A failed attestation, or
     *         an already-registered credential id.
     */
    private function enrol(
        RegistrationOptionsInterface $options,
        string $clientResponseJson,
    ): RegisteredCredentialInterface {
        $credential = $this->verifier->verifyRegistration($options, $clientResponseJson);
        if ($this->credentials->findByCredentialId($credential->credentialId()) !== null) {
            throw new InvalidWebAuthnRegistrationException('This WebAuthn credential is already registered.');
        }

        $this->credentials->save($credential);

        return $credential;
    }

    /**
     * Build login options scoped to the passkeys enrolled for the given user
     * handle; the empty handle yields a usernameless/discoverable login.
     *
     * The answer lists the user's credential ids, so the handle must be an
     * opaque, random surrogate or come from an authenticated context, never a
     * username or email an unauthenticated caller supplies. With a decoy secret
     * configured, an unknown non-empty handle gets one deterministic decoy
     * descriptor instead of an empty list, and {@see WebAuthnAuthenticator}
     * refuses an assertion made with it at the same step as a wrong signature.
     * The decoy is always one descriptor, with a 32-byte id and the transports of
     * a platform passkey: it does not hide a user who has several passkeys, or one
     * of another kind, which is why the handle must stay opaque.
     *
     * @throws WebAuthnExceptionInterface The options cannot be built (fail-closed).
     */
    public function startAuthentication(string $userHandle): AssertionOptionsInterface
    {
        $allowed = $this->credentials->findByUserHandle($userHandle);
        if ($allowed === [] && $userHandle !== '' && $this->decoySecret !== null) {
            $allowed = [$this->decoyFor($userHandle, $this->decoySecret)];
        }

        return $this->verifier->createAssertionOptions($allowed);
    }

    /** A stable, unverifiable descriptor for an unknown handle (never persisted). */
    private function decoyFor(string $userHandle, #[\SensitiveParameter] string $secret): RegisteredCredential
    {
        $id = substr(
            hash_hmac('sha256', 'webauthn-decoy:' . $userHandle, $secret, binary: true),
            0,
            self::DECOY_ID_BYTES,
        );

        return new RegisteredCredential(
            credentialId: Base64Url::encode($id),
            publicKey: '',
            userHandle: $userHandle,
            signCount: 0,
            transports: self::DECOY_TRANSPORTS,
        );
    }
}
