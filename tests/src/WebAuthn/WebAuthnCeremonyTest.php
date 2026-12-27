<?php

declare(strict_types=1);

namespace WaffleTests\Commons\Auth\WebAuthn;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\IgnoreDeprecations;
use PHPUnit\Framework\TestCase;
use Waffle\Commons\Auth\WebAuthn\Exception\InvalidWebAuthnRegistrationException;
use Waffle\Commons\Auth\WebAuthn\WebAuthnCeremony;
use Waffle\Commons\Auth\WebAuthn\WebAuthnLibAdapter;
use Waffle\Commons\Auth\WebAuthn\WebAuthnUser;
use Waffle\Commons\Contracts\Auth\WebAuthn\RegisteredCredentialInterface;
use WaffleTests\Commons\Auth\WebAuthn\Helper\InMemoryCredentialRepository;
use WaffleTests\Commons\Auth\WebAuthn\Helper\InMemoryRegistrationStore;
use WaffleTests\Commons\Auth\WebAuthn\Helper\StubVerifier;
use WaffleTests\Commons\Auth\WebAuthn\Helper\WebAuthnFixtureFactory;

#[CoversClass(WebAuthnCeremony::class)]
final class WebAuthnCeremonyTest extends TestCase
{
    private WebAuthnLibAdapter $adapter;

    private WebAuthnFixtureFactory $fixture;

    private InMemoryCredentialRepository $credentials;

    private InMemoryRegistrationStore $registrations;

    protected function setUp(): void
    {
        $this->adapter = new WebAuthnLibAdapter(
            WebAuthnFixtureFactory::RP_ID,
            'Waffle Test RP',
            [WebAuthnFixtureFactory::ORIGIN],
        );
        $this->fixture = new WebAuthnFixtureFactory();
        $this->credentials = new InMemoryCredentialRepository();
        $this->registrations = new InMemoryRegistrationStore();
    }

    private function ceremony(): WebAuthnCeremony
    {
        return new WebAuthnCeremony($this->adapter, $this->credentials, $this->registrations);
    }

    /** Enrols the fixture's passkey through a whole ceremony. */
    private function enrol(WebAuthnCeremony $ceremony): RegisteredCredentialInterface
    {
        $options = $ceremony->startRegistration($this->user());
        $this->registrations->put('enrol-1', $options);

        return $ceremony->completeRegistration(
            'enrol-1',
            $this->fixture->registrationResponseJson($options->challenge()),
        );
    }

    private function user(): WebAuthnUser
    {
        return new WebAuthnUser(WebAuthnFixtureFactory::USER_HANDLE, 'alice', 'Alice');
    }

    public function testStartRegistrationIssuesOptions(): void
    {
        $options = $this->ceremony()->startRegistration($this->user());

        self::assertNotSame('', $options->challenge());
    }

    public function testCompleteRegistrationVerifiesAndPersistsTheCredential(): void
    {
        $credential = $this->enrol($this->ceremony());

        self::assertSame($this->fixture->credentialId(), $credential->credentialId());
        self::assertNotNull($this->credentials->findByCredentialId($this->fixture->credentialId()));
    }

    /**
     * The options come from the caller there, so nothing keeps the client from choosing them.
     *
     * @deprecated since 0.1.0-beta8: tests the deprecated finishRegistration() (B15); removed with it in 1.0.0-RC1
     */
    #[IgnoreDeprecations]
    public function testFinishRegistrationIsDeprecatedAndStillWorks(): void
    {
        $this->expectUserDeprecationMessageMatches(
            '/finishRegistration\(\) is deprecated since 0\.1\.0-beta8, use completeRegistration\(\)/',
        );
        $ceremony = $this->ceremony();
        $options = $ceremony->startRegistration($this->user());

        $credential = $ceremony->finishRegistration(
            $options,
            $this->fixture->registrationResponseJson($options->challenge()),
        );

        self::assertSame($this->fixture->credentialId(), $credential->credentialId());
        self::assertNotNull($this->credentials->findByCredentialId($this->fixture->credentialId()));
    }

    public function testAFailedRegistrationPersistsNothing(): void
    {
        $ceremony = $this->ceremony();
        $options = $ceremony->startRegistration($this->user());
        $this->registrations->put('enrol-1', $options);

        try {
            $ceremony->completeRegistration('enrol-1', $this->fixture->registrationResponseJson(
                $options->challenge(),
                'https://evil.example.com',
            ));
            self::fail('Expected a registration failure.');
        } catch (InvalidWebAuthnRegistrationException $e) {
            self::assertSame(400, $e->getCode());
        }

        self::assertNull($this->credentials->findByCredentialId($this->fixture->credentialId()));
    }

    public function testStartRegistrationExcludesAlreadyEnrolledCredentials(): void
    {
        $ceremony = $this->ceremony();
        $credential = $this->enrol($ceremony);

        $second = $ceremony->startRegistration($this->user());

        self::assertStringContainsString($credential->credentialId(), $second->toJson());
    }

    public function testStartAuthenticationScopesOptionsToEnrolledPasskeys(): void
    {
        $ceremony = $this->ceremony();
        $credential = $this->enrol($ceremony);

        $options = $ceremony->startAuthentication(WebAuthnFixtureFactory::USER_HANDLE);

        self::assertStringContainsString($credential->credentialId(), $options->toJson());
    }

    public function testStartAuthenticationForAnUnknownUserYieldsDiscoverableLogin(): void
    {
        $options = new WebAuthnCeremony(new StubVerifier(), $this->credentials)->startAuthentication('nobody');

        self::assertSame('assert-challenge', $options->challenge());
    }
}
