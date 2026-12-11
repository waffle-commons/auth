<?php

declare(strict_types=1);

namespace Waffle\Commons\Auth\WebAuthn;

use Waffle\Commons\Contracts\Auth\WebAuthn\WebAuthnChallengeStoreInterface as ChallengeStoreContract;

/**
 * Single-use store for the assertion options issued at the start of a login ceremony (AUTH-01), now a contract.
 *
 * @deprecated since 0.1.0-beta8: the store is a contract (D-039); use
 *             Waffle\Commons\Contracts\Auth\WebAuthn\WebAuthnChallengeStoreInterface; removed in 1.0.0-RC1
 */
interface WebAuthnChallengeStoreInterface extends ChallengeStoreContract {}
