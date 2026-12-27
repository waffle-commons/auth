<?php

declare(strict_types=1);

namespace WaffleTests\Commons\Auth\WebAuthn;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use Waffle\Commons\Auth\WebAuthn\AssertionOptions;
use Waffle\Commons\Auth\WebAuthn\Exception\InvalidWebAuthnAssertionException;
use Waffle\Commons\Auth\WebAuthn\Exception\InvalidWebAuthnRegistrationException;
use Waffle\Commons\Auth\WebAuthn\RegisteredCredential;
use Waffle\Commons\Auth\WebAuthn\RegistrationOptions;
use Waffle\Commons\Auth\WebAuthn\WebAuthnLibAdapter;
use Waffle\Commons\Auth\WebAuthn\WebAuthnUser;
use Waffle\Commons\Contracts\Auth\WebAuthn\RegisteredCredentialInterface;
use Waffle\Commons\Utils\Codec\Base64Url;
use WaffleTests\Commons\Auth\WebAuthn\Helper\W3cTestVectors;

use function bin2hex;
use function chr;
use function hex2bin;
use function json_encode;
use function ord;
use function str_replace;
use function strlen;

/**
 * [SPK-03] The passkey adapter against the literal W3C test vectors: Web Authentication Level 3, section 16
 * ({@see W3cTestVectors}).
 *
 * The beta5 fixture ({@see Helper\WebAuthnFixtureFactory}) signs with the library that verifies. These
 * examples come from the specification, so an accept here shows that the adapter reads what a browser and an
 * authenticator send. Each test follows the specification's procedure for relying parties: the registration is
 * validated with the example's challenge, then the authentication with the same challenge input and the
 * credential that the registration produced. Each refusal changes one thing against example 16.2, except those
 * of examples 16.4 and 16.5.
 *
 * Examples 16.4 and 16.5 run in a cross-origin iframe, and the adapter refuses both of their ceremonies. To
 * reach their authentication, each test registers the example's own attestation with the iframe taken out of
 * its client data. The "none" attestation signs no client data, so the credential is still the example's. The
 * assertion that follows signs its client data, and stays literal.
 */
#[CoversClass(WebAuthnLibAdapter::class)]
#[CoversClass(RegistrationOptions::class)]
#[CoversClass(AssertionOptions::class)]
#[CoversClass(RegisteredCredential::class)]
#[CoversClass(WebAuthnUser::class)]
final class WebAuthnW3cTestVectorsTest extends TestCase
{
    public function testTheExampleWithNoAttestationRegistersThenAuthenticates(): void
    {
        $adapter = self::adapter();

        $credential = self::register($adapter, W3cTestVectors::NONE_ES256['registration']);

        self::assertSame(
            self::base64Url(W3cTestVectors::NONE_ES256['registration']['credentialId']),
            $credential->credentialId(),
        );
        self::assertSame(0, $credential->signCount());
        // The stored key is the COSE key that the authenticator put in the attestation object, byte for byte.
        self::assertStringContainsString(
            self::decoded($credential->publicKey()),
            self::binary(W3cTestVectors::NONE_ES256['registration']['attestationObject']),
        );
        self::assertSame(0, self::authenticate($adapter, $credential, W3cTestVectors::NONE_ES256['authentication']));
    }

    public function testTheExampleWithTheLongestCredentialIdRegistersThenAuthenticates(): void
    {
        $adapter = self::adapter();

        $credential = self::register($adapter, W3cTestVectors::LONG_CREDENTIAL_ID['registration']);

        // 1023 bytes: the longest credential id that the specification allows.
        self::assertSame(1023, strlen(self::decoded($credential->credentialId())));
        self::assertSame(
            self::base64Url(W3cTestVectors::LONG_CREDENTIAL_ID['registration']['credentialId']),
            $credential->credentialId(),
        );
        self::assertSame(0, self::authenticate(
            $adapter,
            $credential,
            W3cTestVectors::LONG_CREDENTIAL_ID['authentication'],
        ));
    }

    public function testARegistrationAnsweringAnotherChallengeIsRefused(): void
    {
        $adapter = self::adapter();
        $options = self::registrationOptions($adapter, W3cTestVectors::NONE_ES256['authentication']['challenge']);

        $this->expectException(InvalidWebAuthnRegistrationException::class);

        $adapter->verifyRegistration($options, self::attestationResponse(W3cTestVectors::NONE_ES256['registration']));
    }

    public function testARegistrationForAnotherRelyingPartyIdIsRefused(): void
    {
        // The origin is still allowed: only the RP ID hash in the authenticator data differs.
        $adapter = new WebAuthnLibAdapter('example.com', 'W3C test vectors', [W3cTestVectors::ORIGIN]);

        $this->expectException(InvalidWebAuthnRegistrationException::class);

        self::register($adapter, W3cTestVectors::NONE_ES256['registration']);
    }

    public function testARegistrationFromAnOriginThatIsNotAllowedIsRefused(): void
    {
        $adapter = new WebAuthnLibAdapter(W3cTestVectors::RP_ID, 'W3C test vectors', ['https://login.example.org']);

        $this->expectException(InvalidWebAuthnRegistrationException::class);

        self::register($adapter, W3cTestVectors::NONE_ES256['registration']);
    }

    public function testARegistrationWithoutUserVerificationIsRefusedWhenTheRelyingPartyRequiresIt(): void
    {
        // The example's authenticator data flags (0x59) leave the UV bit clear.
        $this->expectException(InvalidWebAuthnRegistrationException::class);

        self::register(self::adapter('required'), W3cTestVectors::NONE_ES256['registration']);
    }

    public function testARegistrationInACrossOriginIframeIsRefused(): void
    {
        // Example 16.4 runs in an iframe that is not same-origin with its ancestors: its client data sets
        // crossOrigin to true and names no topOrigin.
        $this->expectException(InvalidWebAuthnRegistrationException::class);
        $this->expectExceptionMessage('cross-origin iframe');

        self::register(self::adapter(), W3cTestVectors::CROSS_ORIGIN['registration']);
    }

    public function testAnAssertionInACrossOriginIframeIsRefused(): void
    {
        $adapter = self::adapter();
        $credential = self::register($adapter, self::withClientData(
            W3cTestVectors::CROSS_ORIGIN['registration'],
            '"crossOrigin":true',
            '"crossOrigin":false',
        ));
        self::assertSame(
            self::base64Url(W3cTestVectors::CROSS_ORIGIN['registration']['credentialId']),
            $credential->credentialId(),
        );

        $this->expectException(InvalidWebAuthnAssertionException::class);
        $this->expectExceptionMessage('cross-origin iframe');

        self::authenticate($adapter, $credential, W3cTestVectors::CROSS_ORIGIN['authentication']);
    }

    public function testARegistrationInAnIframeOfAnotherSiteIsRefused(): void
    {
        // Example 16.5 runs in an iframe of https://example.com: its client data sets crossOrigin to true and
        // names that page as its topOrigin.
        $this->expectException(InvalidWebAuthnRegistrationException::class);
        $this->expectExceptionMessage('cross-origin iframe');

        self::register(self::adapter(), W3cTestVectors::TOP_ORIGIN['registration']);
    }

    public function testAnAssertionInAnIframeOfAnotherSiteIsRefused(): void
    {
        $adapter = self::adapter();
        $credential = self::register($adapter, self::withClientData(
            W3cTestVectors::TOP_ORIGIN['registration'],
            ',"crossOrigin":true,"topOrigin":"https://example.com"',
            '',
        ));
        self::assertSame(
            self::base64Url(W3cTestVectors::TOP_ORIGIN['registration']['credentialId']),
            $credential->credentialId(),
        );

        $this->expectException(InvalidWebAuthnAssertionException::class);
        $this->expectExceptionMessage('cross-origin iframe');

        self::authenticate($adapter, $credential, W3cTestVectors::TOP_ORIGIN['authentication']);
    }

    public function testAClientDataThatNamesATopOriginIsRefusedWhateverItsCrossOrigin(): void
    {
        // Example 16.5 with crossOrigin set to false: a topOrigin alone reports a framed ceremony.
        $this->expectException(InvalidWebAuthnRegistrationException::class);
        $this->expectExceptionMessage('cross-origin iframe');

        self::register(self::adapter(), self::withClientData(
            W3cTestVectors::TOP_ORIGIN['registration'],
            '"crossOrigin":true',
            '"crossOrigin":false',
        ));
    }

    public function testAnAssertionWithAnAlteredSignatureIsRefused(): void
    {
        $adapter = self::adapter();
        $credential = self::register($adapter, W3cTestVectors::NONE_ES256['registration']);
        $altered = [
            ...W3cTestVectors::NONE_ES256['authentication'],
            'signature' => self::withLastByteFlipped(W3cTestVectors::NONE_ES256['authentication']['signature']),
        ];

        $this->expectException(InvalidWebAuthnAssertionException::class);

        self::authenticate($adapter, $credential, $altered);
    }

    public function testAnAssertionOverAlteredAuthenticatorDataIsRefused(): void
    {
        $adapter = self::adapter();
        $credential = self::register($adapter, W3cTestVectors::NONE_ES256['registration']);
        // The last byte is the signature counter's: the signed bytes change, the signature does not.
        $altered = [
            ...W3cTestVectors::NONE_ES256['authentication'],
            'authenticatorData' => self::withLastByteFlipped(
                W3cTestVectors::NONE_ES256['authentication']['authenticatorData'],
            ),
        ];

        $this->expectException(InvalidWebAuthnAssertionException::class);

        self::authenticate($adapter, $credential, $altered);
    }

    public function testAnAssertionAnsweringAnotherChallengeIsRefused(): void
    {
        $adapter = self::adapter();
        $credential = self::register($adapter, W3cTestVectors::NONE_ES256['registration']);
        $options = self::assertionOptions(
            $adapter,
            $credential,
            W3cTestVectors::NONE_ES256['registration']['challenge'],
        );

        $this->expectException(InvalidWebAuthnAssertionException::class);

        $adapter->verifyAssertion(
            $options,
            self::assertionResponse($credential, W3cTestVectors::NONE_ES256['authentication']),
            $credential,
        );
    }

    public function testAnAssertionWithoutUserVerificationIsRefusedWhenTheRelyingPartyRequiresIt(): void
    {
        // Enrolled while UV was preferred, then the relying party requires it: the assertion's flags (0x19)
        // leave the UV bit clear.
        $credential = self::register(self::adapter(), W3cTestVectors::NONE_ES256['registration']);

        $this->expectException(InvalidWebAuthnAssertionException::class);

        self::authenticate(self::adapter('required'), $credential, W3cTestVectors::NONE_ES256['authentication']);
    }

    private static function adapter(string $userVerification = 'preferred'): WebAuthnLibAdapter
    {
        return new WebAuthnLibAdapter(
            W3cTestVectors::RP_ID,
            'W3C test vectors',
            [W3cTestVectors::ORIGIN],
            $userVerification,
        );
    }

    /**
     * @param array{challenge: string, clientDataJSON: string, attestationObject: string, credentialId: string} $example
     */
    private static function register(WebAuthnLibAdapter $adapter, array $example): RegisteredCredentialInterface
    {
        return $adapter->verifyRegistration(
            self::registrationOptions($adapter, $example['challenge']),
            self::attestationResponse($example),
        );
    }

    /**
     * @param array{challenge: string, clientDataJSON: string, authenticatorData: string, signature: string} $example
     */
    private static function authenticate(
        WebAuthnLibAdapter $adapter,
        RegisteredCredentialInterface $credential,
        array $example,
    ): int {
        return $adapter->verifyAssertion(
            self::assertionOptions($adapter, $credential, $example['challenge']),
            self::assertionResponse($credential, $example),
            $credential,
        );
    }

    /**
     * Options that the adapter issued, with the example's challenge in place of the random one.
     */
    private static function registrationOptions(WebAuthnLibAdapter $adapter, string $challengeHex): RegistrationOptions
    {
        $issued = $adapter->createRegistrationOptions(new WebAuthnUser('w3c-test-user', 'w3c', 'W3C test vectors'));
        $challenge = self::base64Url($challengeHex);

        return new RegistrationOptions($challenge, self::withChallenge(
            $issued->toJson(),
            $issued->challenge(),
            $challenge,
        ));
    }

    /**
     * Options that the adapter issued for the credential, with the example's challenge in place of the random one.
     */
    private static function assertionOptions(
        WebAuthnLibAdapter $adapter,
        RegisteredCredentialInterface $credential,
        string $challengeHex,
    ): AssertionOptions {
        $issued = $adapter->createAssertionOptions([$credential]);
        $challenge = self::base64Url($challengeHex);

        return new AssertionOptions($challenge, self::withChallenge(
            $issued->toJson(),
            $issued->challenge(),
            $challenge,
        ));
    }

    /**
     * The example with one change to its client data, made on the JSON text that the client would send.
     *
     * @param array{challenge: string, clientDataJSON: string, attestationObject: string, credentialId: string} $example
     *
     * @return array{challenge: string, clientDataJSON: string, attestationObject: string, credentialId: string}
     */
    private static function withClientData(array $example, string $search, string $replace): array
    {
        $count = 0;
        $clientData = str_replace($search, $replace, self::binary($example['clientDataJSON']), $count);
        self::assertSame(1, $count, 'The client data carries the changed text exactly once.');

        return [...$example, 'clientDataJSON' => bin2hex($clientData)];
    }

    private static function withChallenge(string $json, string $issued, string $challenge): string
    {
        $count = 0;
        $replaced = str_replace($issued, $challenge, $json, $count);
        self::assertSame(1, $count, 'The issued options carry their challenge exactly once.');

        return $replaced;
    }

    /**
     * @param array{challenge: string, clientDataJSON: string, attestationObject: string, credentialId: string} $example
     */
    private static function attestationResponse(array $example): string
    {
        return self::credentialJson(self::base64Url($example['credentialId']), [
            'clientDataJSON' => self::base64Url($example['clientDataJSON']),
            'attestationObject' => self::base64Url($example['attestationObject']),
        ]);
    }

    /**
     * @param array{challenge: string, clientDataJSON: string, authenticatorData: string, signature: string} $example
     */
    private static function assertionResponse(RegisteredCredentialInterface $credential, array $example): string
    {
        return self::credentialJson($credential->credentialId(), [
            'clientDataJSON' => self::base64Url($example['clientDataJSON']),
            'authenticatorData' => self::base64Url($example['authenticatorData']),
            'signature' => self::base64Url($example['signature']),
        ]);
    }

    /**
     * @param array<string, string> $response
     */
    private static function credentialJson(string $credentialId, array $response): string
    {
        return json_encode([
            'id' => $credentialId,
            'rawId' => $credentialId,
            'type' => 'public-key',
            'response' => $response,
        ], JSON_THROW_ON_ERROR);
    }

    private static function withLastByteFlipped(string $hex): string
    {
        $binary = self::binary($hex);
        $last = strlen($binary) - 1;
        $binary[$last] = chr(ord($binary[$last]) ^ 0x01);

        return bin2hex($binary);
    }

    private static function base64Url(string $hex): string
    {
        return Base64Url::encode(self::binary($hex));
    }

    private static function binary(string $hex): string
    {
        $binary = hex2bin($hex);
        if ($binary === false) {
            self::fail('A W3C test vector is not valid hex.');
        }

        return $binary;
    }

    private static function decoded(string $base64Url): string
    {
        return Base64Url::decode($base64Url) ?? self::fail('The adapter returned a value that is not base64url.');
    }
}
