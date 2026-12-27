<?php

declare(strict_types=1);

namespace Waffle\Commons\Auth\WebAuthn;

use InvalidArgumentException;
use JsonException;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Log\LoggerInterface;
use Waffle\Commons\Auth\Identity\UserIdentity;
use Waffle\Commons\Auth\WebAuthn\Exception\InvalidWebAuthnAssertionException;
use Waffle\Commons\Contracts\Auth\AuthenticatorInterface;
use Waffle\Commons\Contracts\Auth\Constant;
use Waffle\Commons\Contracts\Auth\UserIdentityInterface;
use Waffle\Commons\Contracts\Auth\WebAuthn\AssertionOptionsInterface;
use Waffle\Commons\Contracts\Auth\WebAuthn\CredentialRepositoryInterface;
use Waffle\Commons\Contracts\Auth\WebAuthn\Exception\InvalidWebAuthnAssertionExceptionInterface;
use Waffle\Commons\Contracts\Auth\WebAuthn\SignCountCompareAndSetInterface;
use Waffle\Commons\Contracts\Auth\WebAuthn\WebAuthnChallengeStoreInterface;
use Waffle\Commons\Contracts\Auth\WebAuthn\WebAuthnVerifierInterface;
use Waffle\Commons\Utils\Codec\Base64Url;

use function is_string;

/**
 * Inbound WebAuthn (passkey) scheme (AUTH-01) — mirrors {@see \Waffle\Commons\Auth\Authenticator\JwtAuthenticator}.
 *
 * `supports()` is a presence check only: does the request carry the
 * {@see self::CEREMONY_HEADER} that names a pending login ceremony? `authenticate()`
 * then replays the issued options from the injected
 * {@see WebAuthnChallengeStoreInterface}, looks up the asserted credential in the
 * app's {@see CredentialRepositoryInterface}, delegates the cryptographic check
 * to the {@see WebAuthnVerifierInterface}, advances the stored signature counter
 * (clone detection), and maps the result into a verified identity.
 *
 * Stateless (FrankenPHP rule): the challenge is never held in worker memory — the
 * store and the credential repository are injected and provided by the app.
 * Fail-closed: any missing piece or verification failure throws an
 * {@see \Waffle\Commons\Contracts\Auth\Exception\AuthenticationExceptionInterface}.
 *
 * An unknown credential id is refused only after the verification an enrolled
 * one pays for, run against a key no passkey uses, so the time and the step of
 * the refusal do not tell the two apart (CWE-208).
 */
final readonly class WebAuthnAuthenticator implements AuthenticatorInterface
{
    /** Header naming the pending login ceremony whose options were issued by the server: the contract's (D-040). */
    public const string CEREMONY_HEADER = Constant::WEBAUTHN_CEREMONY_HEADER;

    private const string NO_COMPARE_AND_SET_WARNING =
        'The WebAuthn credential repository {repository} does not '
            . 'implement SignCountCompareAndSetInterface: the signature counter is a plain write, so concurrent '
            . 'assertions from a cloned authenticator are not detected.';

    /**
     * The key an assertion for an unknown credential id is verified against: a P-256 point in COSE form (ES256),
     * base64url. That assertion is refused whatever the verification answers, so no private half has to stay secret.
     */
    private const string DECOY_PUBLIC_KEY = 'pQECAyYgASFYIJeAyjrbHGAdpTE75j2cTBDalxTceShqvX4mnLvIuo_2Ilgg2OJtr2C5dcJ-Lqw8UwqskGHFY0PayjPx0N7HZXvGMPA';

    /**
     * @param LoggerInterface|null $logger Told once, here at construction (per
     *        worker boot, never per request), when the repository offers no
     *        {@see SignCountCompareAndSetInterface}: the counter is then a plain
     *        write and concurrent clone assertions are not detected.
     */
    public function __construct(
        private WebAuthnVerifierInterface $verifier,
        private WebAuthnChallengeStoreInterface $challenges,
        private CredentialRepositoryInterface $credentials,
        ?LoggerInterface $logger = null,
    ) {
        if ($this->credentials instanceof SignCountCompareAndSetInterface) {
            return;
        }

        $logger?->warning(self::NO_COMPARE_AND_SET_WARNING, ['repository' => $this->credentials::class]);
    }

    #[\Override]
    public function supports(ServerRequestInterface $request): bool
    {
        return $request->getHeaderLine(self::CEREMONY_HEADER) !== '';
    }

    #[\Override]
    public function authenticate(ServerRequestInterface $request): UserIdentityInterface
    {
        $ceremonyId = $request->getHeaderLine(self::CEREMONY_HEADER);
        if ($ceremonyId === '') {
            throw new InvalidWebAuthnAssertionException('Missing WebAuthn ceremony identifier.');
        }

        $options = $this->challenges->take($ceremonyId);
        if ($options === null) {
            throw new InvalidWebAuthnAssertionException('Unknown or expired WebAuthn login ceremony.');
        }

        $clientResponseJson = (string) $request->getBody();
        ['id' => $credentialId, 'userHandle' => $userHandle] = self::asserted($clientResponseJson);

        $credential = $this->credentials->findByCredentialId($credentialId);
        if ($credential === null) {
            throw $this->refusalOfUnknown(
                $options,
                $clientResponseJson,
                new RegisteredCredential(
                    credentialId: $credentialId,
                    publicKey: self::DECOY_PUBLIC_KEY,
                    userHandle: $userHandle,
                    signCount: 0,
                ),
            );
        }

        $newSignCount = $this->verifier->verifyAssertion($options, $clientResponseJson, $credential);
        $this->advanceSignCount($credentialId, $credential->signCount(), $newSignCount);

        try {
            return new UserIdentity(subject: $credential->userHandle());
        } catch (InvalidArgumentException $e) {
            throw new InvalidWebAuthnAssertionException(
                'The verified WebAuthn credential has no usable user handle.',
                previous: $e,
            );
        }
    }

    /**
     * The refusal of a credential id nobody registered, after the checks an enrolled one goes through. `$decoy`
     * carries the asserted id and user handle, so those checks reach the signature, as they do for a wrong
     * signature under an enrolled id.
     */
    private function refusalOfUnknown(
        AssertionOptionsInterface $options,
        string $clientResponseJson,
        RegisteredCredential $decoy,
    ): InvalidWebAuthnAssertionException {
        $refused = null;
        try {
            $this->verifier->verifyAssertion($options, $clientResponseJson, $decoy);
        } catch (InvalidWebAuthnAssertionExceptionInterface $e) {
            $refused = $e;
        }

        return new InvalidWebAuthnAssertionException('Unknown WebAuthn credential.', previous: $refused);
    }

    /**
     * Persist the verified counter. A repository that offers a compare-and-set
     * ({@see SignCountCompareAndSetInterface}) gets one, and losing it means
     * another assertion advanced the same counter meanwhile: a cloned
     * authenticator used concurrently, rejected fail-closed.
     *
     * @throws InvalidWebAuthnAssertionException The compare-and-set lost the race.
     * @throws InvalidWebAuthnAssertionExceptionInterface The repository refused a counter that does not advance.
     */
    private function advanceSignCount(string $credentialId, int $storedSignCount, int $newSignCount): void
    {
        if (!$this->credentials instanceof SignCountCompareAndSetInterface) {
            $this->credentials->updateSignCount($credentialId, $newSignCount);

            return;
        }

        if (!$this->credentials->compareAndSetSignCount($credentialId, $storedSignCount, $newSignCount)) {
            throw new InvalidWebAuthnAssertionException(
                'The WebAuthn signature counter changed during verification (possible cloned authenticator).',
            );
        }
    }

    /**
     * The (base64url) credential id the browser reported, used to locate the
     * stored passkey, and the user handle it asserts, decoded (empty when it
     * asserts none). The PSR-7 body is the scheme's untyped wire boundary, so
     * the `json_decode()` shape is narrowed by `is_string()` before use and a
     * malformed body fails closed.
     *
     * @return array{id: string, userHandle: string}
     *
     * @throws InvalidWebAuthnAssertionException When the body is not a WebAuthn
     *         credential carrying a string `id`.
     */
    private static function asserted(string $clientResponseJson): array
    {
        try {
            $decoded = json_decode($clientResponseJson, associative: true, flags: JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            throw new InvalidWebAuthnAssertionException('The WebAuthn assertion body is not valid JSON.', previous: $e);
        }

        $id = is_array($decoded) ? $decoded['id'] ?? null : null;
        if (!is_string($id) || $id === '') {
            throw new InvalidWebAuthnAssertionException('The WebAuthn assertion body is missing a credential id.');
        }

        $response = $decoded['response'] ?? null;
        $handle = is_array($response) ? $response['userHandle'] ?? null : null;

        return ['id' => $id, 'userHandle' => is_string($handle) ? Base64Url::decode($handle) ?? '' : ''];
    }
}
