<?php

declare(strict_types=1);

namespace Waffle\Commons\Auth\Authenticator;

use Psr\Http\Message\ServerRequestInterface;
use Waffle\Commons\Auth\Exception\AuthenticationException;
use Waffle\Commons\Auth\Exception\MissingAuthSecretException;
use Waffle\Commons\Contracts\Auth\AuthenticatorInterface;
use Waffle\Commons\Contracts\Auth\Constant;
use Waffle\Commons\Contracts\Auth\UserIdentityInterface;
use Waffle\Commons\Utils\Security\KeyMaterial;

/**
 * Inbound API-key scheme (RFC-021 §4.6).
 *
 * Matches the configured header (default `X-Api-Key`) against the key →
 * identity map using `hash_equals()` — constant time per candidate, no
 * dictionary lookup on the secret value.
 *
 * Fail-closed boot: every configured key must carry at least
 * `Constant::MIN_SECRET_BYTES` (32) bytes of key material under
 * {@see KeyMaterial}, the rule every other secret in this package enforces.
 */
final readonly class ApiKeyAuthenticator implements AuthenticatorInterface
{
    /**
     * Key → identity pairs. A list, not the map: PHP turns an all-digit array
     * key into an int, which `hash_equals()` refuses under strict types.
     *
     * @var list<array{string, UserIdentityInterface}>
     */
    private array $entries;

    /**
     * @param array<array-key, UserIdentityInterface> $identitiesByKey Map of
     *        opaque API key → the identity it authenticates (an all-digit key
     *        arrives as an int array key and is read back as a string).
     * @param string $headerName Header carrying the key.
     *
     * @throws MissingAuthSecretException A key with fewer than
     *         `Constant::MIN_SECRET_BYTES` bytes of key material, the empty
     *         key included.
     */
    public function __construct(
        #[\SensitiveParameter]
        array $identitiesByKey,
        private string $headerName = Constant::API_KEY_HEADER,
    ) {
        $entries = [];
        foreach ($identitiesByKey as $key => $identity) {
            $key = (string) $key;
            if (!KeyMaterial::isStrong($key, Constant::MIN_SECRET_BYTES)) {
                throw new MissingAuthSecretException(sprintf(
                    'An API key is weaker than %s; refusing to initialize the API-key authenticator.',
                    KeyMaterial::rule(Constant::MIN_SECRET_BYTES),
                ));
            }

            $entries[] = [$key, $identity];
        }

        $this->entries = $entries;
    }

    #[\Override]
    public function supports(ServerRequestInterface $request): bool
    {
        return $request->getHeaderLine($this->headerName) !== '';
    }

    #[\Override]
    public function authenticate(ServerRequestInterface $request): UserIdentityInterface
    {
        $candidate = $request->getHeaderLine($this->headerName);

        foreach ($this->entries as [$knownKey, $identity]) {
            if (hash_equals($knownKey, $candidate)) {
                return $identity;
            }
        }

        throw new AuthenticationException('Invalid API key.');
    }
}
