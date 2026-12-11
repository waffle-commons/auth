<?php

declare(strict_types=1);

namespace WaffleTests\Commons\Auth\WebAuthn\Helper;

use Waffle\Commons\Contracts\Auth\WebAuthn\RegistrationOptionsInterface;
use Waffle\Commons\Contracts\Auth\WebAuthn\WebAuthnRegistrationStoreInterface;

/** Hermetic single-use registration store standing in for the app's cache. */
final class InMemoryRegistrationStore implements WebAuthnRegistrationStoreInterface
{
    /** @var array<string, RegistrationOptionsInterface> */
    private array $options = [];

    public function put(string $ceremonyId, RegistrationOptionsInterface $options): void
    {
        $this->options[$ceremonyId] = $options;
    }

    #[\Override]
    public function take(string $ceremonyId): ?RegistrationOptionsInterface
    {
        $options = $this->options[$ceremonyId] ?? null;
        unset($this->options[$ceremonyId]);

        return $options;
    }
}
