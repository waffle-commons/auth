<?php

declare(strict_types=1);

namespace WaffleTests\Commons\Auth\Codec;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\IgnoreDeprecations;
use Waffle\Commons\Auth\Codec\Base64Url;
use Waffle\Commons\Utils\Codec\Base64Url as SharedBase64Url;
use WaffleTests\Commons\Auth\AbstractTestCase;

/** The old name answers as the shared codec does, and says where to go (removed at 1.0.0-RC1). */
#[CoversClass(Base64Url::class)]
final class Base64UrlTest extends AbstractTestCase
{
    /** @deprecated since 0.1.0-beta8: tests the deprecated encode() (B15); removed with it in 1.0.0-RC1 */
    #[IgnoreDeprecations]
    public function testEncodeIsDeprecatedAndDelegates(): void
    {
        $this->expectUserDeprecationMessageMatches(
            '/Base64Url::encode\(\) is deprecated since 0\.1\.0-beta8, use Waffle\\\\Commons\\\\Utils/',
        );

        self::assertSame(SharedBase64Url::encode("\xfb\xff"), Base64Url::encode("\xfb\xff"));
    }

    /** @deprecated since 0.1.0-beta8: tests the deprecated decode() (B15); removed with it in 1.0.0-RC1 */
    #[IgnoreDeprecations]
    public function testDecodeIsDeprecatedAndDelegates(): void
    {
        $this->expectUserDeprecationMessageMatches(
            '/Base64Url::decode\(\) is deprecated since 0\.1\.0-beta8, use Waffle\\\\Commons\\\\Utils/',
        );

        self::assertSame("\xfb\xff", Base64Url::decode('-_8'));
        self::assertNull(Base64Url::decode('not valid base64url!!'));
    }
}
