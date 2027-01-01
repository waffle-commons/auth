<?php

declare(strict_types=1);

namespace Waffle\Commons\Auth\Codec;

use Waffle\Commons\Utils\Codec\Base64Url as SharedBase64Url;

/**
 * The name auth's base64url codec had before utils took it over. Both methods
 * are deprecated and only delegate to {@see SharedBase64Url}, the one copy the
 * security paths share: import that one.
 *
 * @deprecated since 0.1.0-beta8: use Waffle\Commons\Utils\Codec\Base64Url; removed in 1.0.0-RC1
 */
final readonly class Base64Url
{
    /** Encodes binary data to unpadded base64url. */
    #[\Deprecated(message: 'use Waffle\Commons\Utils\Codec\Base64Url::encode()', since: '0.1.0-beta8')]
    public static function encode(string $binary): string
    {
        return SharedBase64Url::encode($binary);
    }

    /**
     * Decodes unpadded base64url; returns null on anything encode() would
     * not have written (padding, whitespace, the plain base64 alphabet and
     * non-zero unused bits included): one value has one spelling.
     */
    #[\Deprecated(message: 'use Waffle\Commons\Utils\Codec\Base64Url::decode()', since: '0.1.0-beta8')]
    public static function decode(string $value): ?string
    {
        return SharedBase64Url::decode($value);
    }
}
