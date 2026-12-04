<?php

declare(strict_types=1);

namespace Waffle\Commons\Auth\WebAuthn;

/**
 * Optional, atomic sign-counter update for a credential repository (AUTH-01,
 * clone detection).
 *
 * {@see \Waffle\Commons\Contracts\Auth\WebAuthn\CredentialRepositoryInterface::updateSignCount()}
 * is a plain write, so two concurrent assertions from an authenticator and its
 * clone, both verified against the same stored counter, could both pass. A
 * repository that also implements this interface lets {@see WebAuthnAuthenticator}
 * advance the counter with a compare-and-set instead and reject the assertion
 * that loses the race.
 */
interface SignCountCompareAndSetInterface
{
    /**
     * Atomically replace the stored counter of `$credentialId` with `$signCount`
     * if, and only if, it still equals `$expectedSignCount` (a single
     * `UPDATE … WHERE sign_count = :expected`, a Redis `WATCH`/Lua script, …).
     *
     * @return bool True when the counter was replaced; false when it had changed
     *              meanwhile or the credential is unknown.
     */
    public function compareAndSetSignCount(string $credentialId, int $expectedSignCount, int $signCount): bool;
}
