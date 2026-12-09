<?php

declare(strict_types=1);

namespace WaffleTests\Commons\Auth\WebAuthn\Helper;

use Waffle\Commons\Contracts\Auth\WebAuthn\CredentialRepositoryInterface;
use Waffle\Commons\Contracts\Auth\WebAuthn\RegisteredCredentialInterface;
use Waffle\Commons\Contracts\Auth\WebAuthn\SignCountCompareAndSetInterface;

/**
 * In-memory repository with an atomic counter update. `$concurrentSignCount`
 * simulates another assertion that advanced the stored counter between this
 * request's read and its write.
 */
final class CompareAndSetCredentialRepository implements CredentialRepositoryInterface, SignCountCompareAndSetInterface
{
    public readonly InMemoryCredentialRepository $inner;

    public ?int $concurrentSignCount = null;

    public function __construct()
    {
        $this->inner = new InMemoryCredentialRepository();
    }

    #[\Override]
    public function findByCredentialId(string $credentialId): ?RegisteredCredentialInterface
    {
        $found = $this->inner->findByCredentialId($credentialId);
        if ($this->concurrentSignCount !== null) {
            $this->inner->updateSignCount($credentialId, $this->concurrentSignCount);
        }

        return $found;
    }

    /**
     * @return list<RegisteredCredentialInterface>
     */
    #[\Override]
    public function findByUserHandle(string $userHandle): array
    {
        return $this->inner->findByUserHandle($userHandle);
    }

    #[\Override]
    public function save(RegisteredCredentialInterface $credential): void
    {
        $this->inner->save($credential);
    }

    #[\Override]
    public function updateSignCount(string $credentialId, int $signCount): void
    {
        $this->inner->updateSignCount($credentialId, $signCount);
    }

    #[\Override]
    public function compareAndSetSignCount(string $credentialId, int $expectedSignCount, int $signCount): bool
    {
        if ($this->inner->signCountOf($credentialId) !== $expectedSignCount) {
            return false;
        }

        $this->inner->updateSignCount($credentialId, $signCount);

        return true;
    }
}
