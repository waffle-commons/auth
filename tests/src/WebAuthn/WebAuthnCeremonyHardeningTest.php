<?php

declare(strict_types=1);

namespace WaffleTests\Commons\Auth\WebAuthn;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Log\AbstractLogger;
use Waffle\Commons\Auth\Exception\MissingAuthSecretException;
use Waffle\Commons\Auth\WebAuthn\Exception\InvalidWebAuthnAssertionException;
use Waffle\Commons\Auth\WebAuthn\Exception\InvalidWebAuthnRegistrationException;
use Waffle\Commons\Auth\WebAuthn\Exception\WebAuthnException;
use Waffle\Commons\Auth\WebAuthn\RegisteredCredential;
use Waffle\Commons\Auth\WebAuthn\WebAuthnAuthenticator;
use Waffle\Commons\Auth\WebAuthn\WebAuthnCeremony;
use Waffle\Commons\Auth\WebAuthn\WebAuthnLibAdapter;
use Waffle\Commons\Auth\WebAuthn\WebAuthnUser;
use Waffle\Commons\Utils\Codec\Base64Url;
use WaffleTests\Commons\Auth\Helper\FakeServerRequest;
use WaffleTests\Commons\Auth\Helper\FakeStream;
use WaffleTests\Commons\Auth\WebAuthn\Helper\CompareAndSetCredentialRepository;
use WaffleTests\Commons\Auth\WebAuthn\Helper\InMemoryChallengeStore;
use WaffleTests\Commons\Auth\WebAuthn\Helper\InMemoryCredentialRepository;
use WaffleTests\Commons\Auth\WebAuthn\Helper\InMemoryRegistrationStore;
use WaffleTests\Commons\Auth\WebAuthn\Helper\RecordingVerifier;
use WaffleTests\Commons\Auth\WebAuthn\Helper\StubCredential;
use WaffleTests\Commons\Auth\WebAuthn\Helper\StubVerifier;
use WaffleTests\Commons\Auth\WebAuthn\Helper\WebAuthnFixtureFactory;

/**
 * S-WA-01 (a registered credential id is never replaced), S-WA-02 (registration
 * replays server-held, single-use options by ceremony id), S-WA-03 (an atomic
 * counter update rejects the assertion that loses the race) and S-WA-05 (a
 * decoy descriptor for an unknown handle). Follow-up: a repository without the
 * compare-and-set is reported once, at construction, to an injected logger.
 */
#[CoversClass(WebAuthnCeremony::class)]
#[CoversClass(WebAuthnAuthenticator::class)]
final class WebAuthnCeremonyHardeningTest extends TestCase
{
    /** A test-only decoy key: 43 raw bytes, outside the hex and base64 alphabets. */
    private const string DECOY_KEY_MATERIAL = 'webauthn.decoy-secret:0123456789-abcdefghij';

    public function testARegisteredCredentialIdIsNeverReplaced(): void
    {
        $credentials = new InMemoryCredentialRepository();
        $victim = new StubCredential(userHandle: 'victim');
        $credentials->save($victim);

        // The stub verifier returns a credential with the victim's id, as a
        // client choosing its own id under `none` attestation would.
        $registrations = new InMemoryRegistrationStore();
        $ceremony = new WebAuthnCeremony(new StubVerifier(), $credentials, $registrations);
        $registrations->put('enrol-1', $ceremony->startRegistration(new WebAuthnUser('attacker', 'eve', 'Eve')));

        try {
            $ceremony->completeRegistration('enrol-1', '{}');
            self::fail('A duplicate credential id must be refused.');
        } catch (InvalidWebAuthnRegistrationException $e) {
            self::assertSame(400, $e->getCode());
        }

        self::assertSame($victim, $credentials->findByCredentialId($victim->credentialId()));
    }

    public function testCompleteRegistrationReplaysTheServerHeldOptionsOnce(): void
    {
        $adapter = new WebAuthnLibAdapter(
            WebAuthnFixtureFactory::RP_ID,
            'Waffle Test RP',
            [WebAuthnFixtureFactory::ORIGIN],
        );
        $fixture = new WebAuthnFixtureFactory();
        $credentials = new InMemoryCredentialRepository();
        $registrations = new InMemoryRegistrationStore();
        $ceremony = new WebAuthnCeremony($adapter, $credentials, $registrations);

        $options = $ceremony->startRegistration(new WebAuthnUser(
            WebAuthnFixtureFactory::USER_HANDLE,
            'alice',
            'Alice',
        ));
        $registrations->put('enrol-1', $options);
        $response = $fixture->registrationResponseJson($options->challenge());

        $credential = $ceremony->completeRegistration('enrol-1', $response);
        self::assertSame($fixture->credentialId(), $credential->credentialId());

        $this->expectException(InvalidWebAuthnRegistrationException::class);
        $this->expectExceptionMessage('Unknown or expired');
        $ceremony->completeRegistration('enrol-1', $response);
    }

    public function testCompleteRegistrationRefusesAnUnknownOrEmptyCeremony(): void
    {
        $ceremony = new WebAuthnCeremony(
            new StubVerifier(),
            new InMemoryCredentialRepository(),
            new InMemoryRegistrationStore(),
        );

        foreach (['', 'never-issued'] as $ceremonyId) {
            try {
                $ceremony->completeRegistration($ceremonyId, '{}');
                self::fail('An unknown ceremony must be refused.');
            } catch (InvalidWebAuthnRegistrationException $e) {
                self::assertStringContainsString('Unknown or expired', $e->getMessage());
            }
        }
    }

    public function testCompleteRegistrationWithoutAStoreIsAWiringFault(): void
    {
        $ceremony = new WebAuthnCeremony(new StubVerifier(), new InMemoryCredentialRepository());

        $this->expectException(WebAuthnException::class);
        $this->expectExceptionMessage('No WebAuthn registration store');

        $ceremony->completeRegistration('enrol-1', '{}');
    }

    public function testAnUnknownHandleGetsAStableDecoyDescriptor(): void
    {
        $verifier = new RecordingVerifier();
        $ceremony = new WebAuthnCeremony(
            $verifier,
            new InMemoryCredentialRepository(),
            decoySecret: self::DECOY_KEY_MATERIAL,
        );

        $ceremony->startAuthentication('unknown-handle');
        $first = $verifier->allowed;
        $ceremony->startAuthentication('unknown-handle');
        $second = $verifier->allowed;
        $ceremony->startAuthentication('other-handle');
        $other = $verifier->allowed;

        self::assertCount(1, $first);
        self::assertSame(self::onlyId($first), self::onlyId($second));
        self::assertNotSame(self::onlyId($first), self::onlyId($other));
        self::assertSame(['internal', 'hybrid'], ($first[0] ?? null)?->transports());
    }

    /**
     * What a client may assert about the user: the handle (null: the one the login was started for), and the padding
     * written after it. Both handles of the test take one `=`.
     *
     * @return iterable<string, array{string|null, string}>
     */
    public static function assertedUserHandles(): iterable
    {
        yield 'the requested handle' => [null, ''];
        yield 'the requested handle, padded' => [null, '='];
        yield 'another handle' => ['another-handle', ''];
        yield 'no handle' => ['', ''];
    }

    /**
     * The decoy costs what an enrolled passkey costs: a forged assertion is refused by the signature check, whatever
     * user handle it carries.
     */
    #[DataProvider('assertedUserHandles')]
    public function testAForgedAssertionIsRefusedAtTheSameStepForTheDecoyAndAnEnrolledPasskey(
        ?string $asserted,
        string $padding,
    ): void {
        $verifier = new RecordingVerifier(
            new WebAuthnLibAdapter(WebAuthnFixtureFactory::RP_ID, 'Waffle Test RP', [WebAuthnFixtureFactory::ORIGIN]),
        );
        $enrolled = new WebAuthnFixtureFactory();
        $credentials = new InMemoryCredentialRepository();
        $credentials->save(
            new RegisteredCredential(
                $enrolled->credentialId(),
                $enrolled->publicKey(),
                'enrolled-handle-1',
                0,
                ['internal', 'hybrid'],
            ),
        );
        $ceremony = new WebAuthnCeremony($verifier, $credentials, decoySecret: self::DECOY_KEY_MATERIAL);
        $challenges = new InMemoryChallengeStore();
        $authenticator = new WebAuthnAuthenticator($verifier, $challenges, $credentials);

        foreach (['enrolled-handle-1', 'unknown-handle'] as $handle) {
            $options = $ceremony->startAuthentication($handle);
            $challenges->put('login', $options);
            $offered = Base64Url::decode(self::onlyId($verifier->allowed)) ?? '';
            self::assertNotSame('', $offered);
            $forged = new WebAuthnFixtureFactory($offered)->assertionResponseJson(
                $options->challenge(),
                corruptSignature: true,
                userHandle: $asserted ?? $handle,
                userHandlePadding: $padding,
            );

            try {
                $authenticator->authenticate(new FakeServerRequest(headers: [
                    WebAuthnAuthenticator::CEREMONY_HEADER => 'login',
                ])->withBody(new FakeStream($forged)));
                self::fail('A forged assertion must be refused.');
            } catch (InvalidWebAuthnAssertionException $refused) {
                self::assertSame(401, $refused->getCode());
            }
        }

        self::assertSame(['Invalid signature.', 'Invalid signature.'], $verifier->refusals);
    }

    /** Whatever the verifier answers for it, an unknown credential id never logs in. */
    public function testAnUnknownCredentialIsRefusedEvenWhenTheVerifierAcceptsIt(): void
    {
        $challenges = new InMemoryChallengeStore();
        $challenges->put('login', new StubVerifier()->createAssertionOptions());
        $authenticator = new WebAuthnAuthenticator(new StubVerifier(), $challenges, new InMemoryCredentialRepository());

        $this->expectException(InvalidWebAuthnAssertionException::class);
        $this->expectExceptionMessage('Unknown WebAuthn credential.');

        $authenticator->authenticate(new FakeServerRequest(headers: [
            WebAuthnAuthenticator::CEREMONY_HEADER => 'login',
        ])->withBody(new FakeStream('{"id":"bm9ib2R5"}')));
    }

    public function testNoDecoyForAnEnrolledOrDiscoverableLogin(): void
    {
        $verifier = new RecordingVerifier();
        $credentials = new InMemoryCredentialRepository();
        $enrolled = new StubCredential(userHandle: 'alice');
        $credentials->save($enrolled);
        $ceremony = new WebAuthnCeremony($verifier, $credentials, decoySecret: self::DECOY_KEY_MATERIAL);

        $ceremony->startAuthentication('alice');
        $enrolledLogin = $verifier->allowed;
        $ceremony->startAuthentication('');
        $discoverableLogin = $verifier->allowed;
        new WebAuthnCeremony($verifier, $credentials)->startAuthentication('unknown-handle');
        $withoutDecoySecret = $verifier->allowed;

        self::assertSame([$enrolled], $enrolledLogin);
        self::assertSame([], $discoverableLogin);
        self::assertSame([], $withoutDecoySecret);
    }

    public function testAShortDecoySecretAbortsConstruction(): void
    {
        $this->expectException(MissingAuthSecretException::class);

        new WebAuthnCeremony(new StubVerifier(), new InMemoryCredentialRepository(), decoySecret: str_repeat('d', 8));
    }

    /** S-A04-07: 40 repeated characters are not 32 bytes of key material. */
    public function testARepeatedDecoySecretAbortsConstruction(): void
    {
        $this->expectException(MissingAuthSecretException::class);
        $this->expectExceptionMessage('weaker than 32 bytes of key material');

        new WebAuthnCeremony(new StubVerifier(), new InMemoryCredentialRepository(), decoySecret: str_repeat('d', 40));
    }

    public function testACompareAndSetRepositoryAdvancesTheCounter(): void
    {
        $credentials = new CompareAndSetCredentialRepository();
        $credentials->save(new StubCredential(signCount: 4));

        $identity = self::authenticate($credentials, 5);

        self::assertSame('stub-user-handle', $identity);
        self::assertSame(5, $credentials->inner->signCountOf('stub-credential-id'));
    }

    public function testTheAssertionThatLosesTheCounterRaceIsRejected(): void
    {
        $credentials = new CompareAndSetCredentialRepository();
        $credentials->save(new StubCredential(signCount: 4));
        // A concurrent assertion (the clone) moved the counter to 5 after this
        // request read 4 and before it writes.
        $credentials->concurrentSignCount = 5;

        try {
            self::authenticate($credentials, 5);
            self::fail('The losing assertion must be rejected.');
        } catch (InvalidWebAuthnAssertionException $e) {
            self::assertStringContainsString('cloned authenticator', $e->getMessage());
        }

        self::assertSame(5, $credentials->inner->signCountOf('stub-credential-id'));
    }

    public function testAPlainRepositoryIsWarnedAboutOnceAtConstruction(): void
    {
        $logger = self::spyLogger();
        $credentials = new InMemoryCredentialRepository();
        $credentials->save(new StubCredential(signCount: 4));
        $challenges = new InMemoryChallengeStore();
        $challenges->put('ceremony-1', new StubVerifier()->createAssertionOptions());
        $challenges->put('ceremony-2', new StubVerifier()->createAssertionOptions());

        $authenticator = new WebAuthnAuthenticator(new StubVerifier(5), $challenges, $credentials, $logger);
        foreach (['ceremony-1', 'ceremony-2'] as $ceremony) {
            $authenticator->authenticate(new FakeServerRequest(headers: [
                WebAuthnAuthenticator::CEREMONY_HEADER => $ceremony,
            ])->withBody(new FakeStream('{"id":"stub-credential-id"}')));
        }

        self::assertSame(['warning'], $logger->levels);
        self::assertStringContainsString('SignCountCompareAndSetInterface', $logger->messages[0] ?? '');
    }

    public function testACompareAndSetRepositoryIsNeverWarnedAbout(): void
    {
        $logger = self::spyLogger();

        new WebAuthnAuthenticator(
            new StubVerifier(),
            new InMemoryChallengeStore(),
            new CompareAndSetCredentialRepository(),
            $logger,
        );

        self::assertSame([], $logger->levels);
    }

    /**
     * @return AbstractLogger&object{levels: list<string>, messages: list<string>}
     */
    private static function spyLogger(): AbstractLogger
    {
        return new class extends AbstractLogger {
            /** @var list<string> */
            public array $levels = [];

            /** @var list<string> */
            public array $messages = [];

            #[\Override]
            public function log(mixed $level, \Stringable|string $message, array $context = []): void
            {
                $this->levels[] = is_string($level) ? $level : '';
                $this->messages[] = (string) $message;
            }
        };
    }

    /**
     * @param list<\Waffle\Commons\Contracts\Auth\WebAuthn\RegisteredCredentialInterface> $allowed
     */
    private static function onlyId(array $allowed): string
    {
        return ($allowed[0] ?? null)?->credentialId() ?? '';
    }

    private static function authenticate(CompareAndSetCredentialRepository $credentials, int $newSignCount): string
    {
        $challenges = new InMemoryChallengeStore();
        $challenges->put('ceremony-1', new StubVerifier()->createAssertionOptions());
        $authenticator = new WebAuthnAuthenticator(new StubVerifier($newSignCount), $challenges, $credentials);

        $request = new FakeServerRequest(headers: [WebAuthnAuthenticator::CEREMONY_HEADER => 'ceremony-1'])->withBody(
            new FakeStream('{"id":"stub-credential-id"}'),
        );

        return $authenticator->authenticate($request)->subject;
    }
}
