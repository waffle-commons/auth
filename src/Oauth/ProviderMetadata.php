<?php

declare(strict_types=1);

namespace Waffle\Commons\Auth\Oauth;

use InvalidArgumentException;
use Waffle\Commons\Contracts\Auth\Oauth\ProviderMetadataInterface;

/**
 * Immutable OAuth2/OIDC provider metadata (RFC-021 §4.5), produced by OIDC
 * discovery or by a shipped {@see ProviderPreset}.
 */
final readonly class ProviderMetadata implements ProviderMetadataInterface
{
    /**
     * @throws InvalidArgumentException Missing mandatory endpoint/issuer, or a
     *         URL that is not https (plain HTTP only to a loopback host, see
     *         {@see SecureUrl}).
     */
    public function __construct(
        public string $issuer,
        public string $authorizationEndpoint,
        public string $tokenEndpoint,
        public ?string $jwksUri = null,
        public ?string $userinfoEndpoint = null,
    ) {
        if ($this->issuer === '' || $this->authorizationEndpoint === '' || $this->tokenEndpoint === '') {
            throw new InvalidArgumentException(
                'Provider metadata requires a non-empty issuer, authorization endpoint, and token endpoint.',
            );
        }

        $urls = [
            'issuer' => $this->issuer,
            'authorization endpoint' => $this->authorizationEndpoint,
            'token endpoint' => $this->tokenEndpoint,
            'JWKS URI' => $this->jwksUri,
            'userinfo endpoint' => $this->userinfoEndpoint,
        ];
        foreach ($urls as $name => $url) {
            if ($url !== null && !SecureUrl::isSecure($url)) {
                throw new InvalidArgumentException(sprintf(
                    'Provider metadata %s "%s" must be https (plain HTTP is accepted for a loopback host only).',
                    $name,
                    $url,
                ));
            }
        }
    }
}
