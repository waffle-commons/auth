<?php

declare(strict_types=1);

namespace Waffle\Commons\Auth\WebAuthn;

use Waffle\Commons\Contracts\Auth\WebAuthn\RegistrationOptionsInterface;

/**
 * Single-use, server-held store for the registration options issued at the start
 * of an enrolment ceremony (AUTH-01): the registration twin of
 * {@see WebAuthnChallengeStoreInterface}.
 *
 * The options carry the challenge, the user handle the credential will be bound
 * to and the user-verification requirement, so they must never round-trip
 * through the client: the app persists what
 * {@see WebAuthnCeremony::startRegistration()} returns against an opaque, random
 * ceremony id in ITS storage (a cache, session, database, …), never worker memory,
 * and {@see WebAuthnCeremony::completeRegistration()} replays them by that id.
 *
 * Implementations MUST:
 *
 *  - return the options at most once (a second `take()` of the same id is null);
 *  - expire them, returning null once their time-to-live has passed (no longer
 *    than the options' own `timeout`; five minutes is a sensible ceiling).
 */
interface WebAuthnRegistrationStoreInterface
{
    /**
     * The options issued for the pending enrolment ceremony, or null when the
     * ceremony is unknown, already consumed, or expired.
     */
    public function take(string $ceremonyId): ?RegistrationOptionsInterface;
}
