<?php

declare(strict_types=1);

namespace Waffle\Commons\Auth\Codec;

use Waffle\Commons\Utils\Codec\Base64Url as SharedBase64Url;

/**
 * Unpadded Base64-URL codec (RFC 4648 §5) used by the assertion, JWT,
 * and OAuth transaction wire formats. Pure functions — no state.
 *
 * It delegates to utils' {@see SharedBase64Url}, the one copy the security
 * paths share, so a change to the strict-decode rule lands in one place.
 */
final readonly class Base64Url
{
    /** Encodes binary data to unpadded base64url. */
    public static function encode(string $binary): string
    {
        return SharedBase64Url::encode($binary);
    }

    /**
     * Decodes unpadded base64url; returns null on any malformed input
     * (strict mode — no silent character skipping).
     */
    public static function decode(string $value): ?string
    {
        return SharedBase64Url::decode($value);
    }
}
